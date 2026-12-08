// Package store keeps client v2 state under <datadir>/v2. It never writes
// outside that directory; v1 state is only read, through internal/legacy.
package store

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/seawise/client/internal/legacy"
)

const (
	SchemaVersion = 1
	SubDir        = "v2"
	StateFile     = "state.json"
	SecretsFile   = "secrets.json"
	LockFile      = "agent.lock"
	MaxTargets    = legacy.MaxServices

	SourceV1Machine = "v1-machine"
	SourceV1FRPC    = "v1-frpc"
	SourceLocal     = "local"
)

var (
	keyIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	uuidRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

var (
	ErrNewerSchema = errors.New("state was written by a newer client")
	ErrUnsafePath  = errors.New("unsafe store path")
	ErrInvalid     = errors.New("invalid state")
	ErrLocked      = errors.New("another agent is using this data directory")
)

type Account struct {
	ServerID      string `json:"server_id"`
	ServerName    string `json:"server_name,omitempty"`
	FRPServerAddr string `json:"frp_server_addr"`
	FRPServerPort int    `json:"frp_server_port"`
	// v2 always uses verified TLS; the v1 value is kept for diagnostics.
	ImportedFRPUseTLS bool   `json:"imported_frp_use_tls"`
	APIURL            string `json:"api_url"`
	UserID            string `json:"user_id,omitempty"`
	UserEmail         string `json:"user_email,omitempty"`
	// DeviceID and KeyID are set when the account was paired with the
	// device key; such an account has no 1.x token.
	DeviceID string `json:"device_id,omitempty"`
	KeyID    string `json:"key_id,omitempty"`
}

// Keyed reports whether the account was paired with the device key.
func (a *Account) Keyed() bool { return a != nil && a.KeyID != "" }

type Target struct {
	LocalID         string `json:"local_id"`
	Name            string `json:"name"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	IconURL         string `json:"icon_url,omitempty"`
	ServerServiceID string `json:"server_service_id,omitempty"`
	Subdomain       string `json:"subdomain,omitempty"`
	Disabled        bool   `json:"disabled,omitempty"`
	Source          string `json:"source"`
	// Grandfathered marks an app imported from 1.x. ConfirmedAt and Allowed
	// are kept from earlier 2.0 builds' local confirmation; they have no
	// effect.
	Grandfathered bool       `json:"grandfathered,omitempty"`
	ConfirmedAt   *time.Time `json:"confirmed_at,omitempty"`
	Allowed       []string   `json:"allowed,omitempty"`
	// ServerDisableRequestedAt is set while the server asks for this app to
	// be turned off; the owner accepts or dismisses it locally.
	ServerDisableRequestedAt *time.Time `json:"server_disable_requested_at,omitempty"`
	// Public is a local public toggle kept from earlier 2.0 builds; it has
	// no effect.
	Public *bool `json:"public,omitempty"`
	// ServerPublic is the server's last report of the app's public flag.
	ServerPublic bool `json:"server_public,omitempty"`
	// RemovedFromAccount marks an app deleted on the website; it stays here
	// turned off until the owner turns it on again or deletes it.
	RemovedFromAccount bool `json:"removed_from_account,omitempty"`
	// AccountOff marks an app turned off on the website; it turns back on
	// when the website turns it on.
	AccountOff bool `json:"account_off,omitempty"`
}

// Grants a target can hold; see internal/targetpolicy.
var KnownGrants = map[string]bool{"public": true, "loopback": true, "sensitive": true, "smtp": true, "gateway": true}

// Hold reasons kept across restarts.
const HoldKillSwitch = "kill_switch"

var persistedHolds = map[string]bool{HoldKillSwitch: true}

type ImportedFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Import struct {
	Layout string `json:"layout"`
	// ServerID is the server the 1.x account was paired with.
	ServerID      string         `json:"server_id,omitempty"`
	AccountSource string         `json:"account_source,omitempty"`
	Files         []ImportedFile `json:"files"`
	Warnings      []string       `json:"warnings,omitempty"`
}

type State struct {
	Schema      int        `json:"schema"`
	CreatedAt   time.Time  `json:"created_at"`
	UpgradedAt  *time.Time `json:"upgraded_at,omitempty"`
	Import      *Import    `json:"import,omitempty"`
	MachineID   string     `json:"machine_id"`
	MachineName string     `json:"machine_name,omitempty"`
	Account     *Account   `json:"account,omitempty"`
	Targets     []Target   `json:"targets"`
	// ServerDisableLog holds when disable requests from the server were
	// recorded, for the rolling cap.
	ServerDisableLog []time.Time `json:"server_disable_log,omitempty"`
	// Holds are hold reasons that survive restarts, such as the kill switch.
	Holds []string `json:"holds,omitempty"`
	// Enrolment tracks the move of an imported 1.x account to the device key.
	Enrolment *Enrolment `json:"enrolment,omitempty"`
}

// HasHold reports whether reason is persisted.
func (st State) HasHold(reason string) bool { return slices.Contains(st.Holds, reason) }

type Secrets struct {
	Schema            int    `json:"schema"`
	FRPToken          string `json:"frp_token,omitempty"`
	AdminPasswordHash string `json:"admin_password_hash,omitempty"`
	// Pairing is the pairing code being polled, kept so an approval is
	// completed after a restart.
	Pairing *PendingPairing `json:"pairing,omitempty"`
}

// PendingPairing is a pairing code issued for the device key KeyID. The
// pair package checks its fields before use.
type PendingPairing struct {
	DeviceCode string    `json:"device_code"`
	UserCode   string    `json:"user_code"`
	Origin     string    `json:"origin"`
	KeyID      string    `json:"key_id"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type Store struct {
	dir     string
	mu      sync.Mutex
	state   State
	secrets Secrets
	lock    *os.File
}

// currentSchema is a variable so tests can exercise migrations.
var currentSchema = SchemaVersion

// migrations[i] upgrades a raw state document from schema i+1 to i+2.
var migrations []func(doc map[string]any) error

// Open locks <dataDir>/v2 for this process and loads it, importing v1
// state on first run. A second Open of the same directory fails with
// ErrLocked until Close.
func Open(dataDir string, now func() time.Time) (*Store, error) {
	dir := filepath.Join(dataDir, SubDir)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	lock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, lock: lock}
	if err := s.open(dataDir, now); err != nil {
		lock.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) open(dataDir string, now func() time.Time) error {
	if err := removeStaleTemps(s.dir); err != nil {
		return fmt.Errorf("clean temp files: %w", err)
	}
	loaded, err := s.load()
	if err != nil {
		return err
	}
	if loaded {
		return nil
	}
	return s.importV1(dataDir, now().UTC())
}

// Close releases the directory lock.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	return err
}

func (s *Store) Dir() string { return s.dir }

// CheckDir refuses a directory that is a symlink, owned by another user or
// accessible to group or others.
func CheckDir(path string) error { return checkDir(path) }

// ReadOwned reads a file in the store directory with the same checks as the
// store's own files.
func ReadOwned(path string) ([]byte, error) { return readOwned(path) }

func (s *Store) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneState(s.state)
}

func (s *Store) Secrets() Secrets {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneSecrets(s.secrets)
}

func cloneSecrets(sec Secrets) Secrets {
	if sec.Pairing != nil {
		p := *sec.Pairing
		sec.Pairing = &p
	}
	return sec
}

// Update applies fn to a copy of the state and persists it. The in-memory
// state changes only if the new file is in place.
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneState(s.state)
	if err := fn(&next); err != nil {
		return err
	}
	next.Schema = currentSchema
	if err := validateState(&next); err != nil {
		return err
	}
	if err := checkAccountToken(&next, &s.secrets); err != nil {
		return err
	}
	err := writeJSON(filepath.Join(s.dir, StateFile), next)
	if err != nil && !errors.Is(err, ErrNotDurable) {
		return err
	}
	s.state = next
	return err
}

func (s *Store) UpdateSecrets(fn func(*Secrets) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneSecrets(s.secrets)
	if err := fn(&next); err != nil {
		return err
	}
	next.Schema = currentSchema
	if err := checkAccountToken(&s.state, &next); err != nil {
		return err
	}
	err := writeJSON(filepath.Join(s.dir, SecretsFile), next)
	if err != nil && !errors.Is(err, ErrNotDurable) {
		return err
	}
	s.secrets = next
	return err
}

func (s *Store) load() (bool, error) {
	statePath := filepath.Join(s.dir, StateFile)
	raw, err := readOwned(statePath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	state, migrated, err := decodeState(raw)
	if err != nil {
		return false, fmt.Errorf("%s: %w", StateFile, err)
	}

	secrets := Secrets{Schema: currentSchema}
	b, err := readOwned(filepath.Join(s.dir, SecretsFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// Both files are written together; a missing one must not reopen first-run setup.
		return false, fmt.Errorf("%w: %s missing", ErrInvalid, SecretsFile)
	case err != nil:
		return false, err
	default:
		if err := strictUnmarshal(b, &secrets); err != nil {
			return false, fmt.Errorf("%s: %w", SecretsFile, err)
		}
		if secrets.Schema > currentSchema {
			return false, fmt.Errorf("%s: %w", SecretsFile, ErrNewerSchema)
		}
	}
	if err := checkAccountToken(&state, &secrets); err != nil {
		return false, err
	}
	// Earlier 2.0 builds imported without the 1.x server id; they had no
	// pairing path, so an account without a device key is the imported one.
	if imp := state.Import; imp != nil && imp.ServerID == "" && imp.AccountSource != "" && state.Account != nil && state.Account.ServerID != "" && !state.Account.Keyed() {
		imp.ServerID = state.Account.ServerID
		migrated = true
	}

	if migrated {
		if err := writeJSON(statePath, state); err != nil && !errors.Is(err, ErrNotDurable) {
			return false, err
		}
	}
	s.state, s.secrets = state, secrets
	return true, nil
}

// checkAccountToken rejects a paired account without its FRP token, which
// would otherwise leave the agent silently idle, unless the account was
// paired with or has switched to its device key.
func checkAccountToken(st *State, sec *Secrets) error {
	if e := st.EnrolmentFor(); st.Account.Keyed() || (e != nil && e.Phase == PhaseSwitched) {
		return nil
	}
	if st.Account != nil && sec.FRPToken == "" {
		return fmt.Errorf("%w: account %s has no frp token in %s", ErrInvalid, st.Account.ServerID, SecretsFile)
	}
	return nil
}

func decodeState(raw []byte) (State, bool, error) {
	var doc map[string]any
	if err := strictUnmarshal(raw, &doc); err != nil {
		return State{}, false, err
	}
	v, ok := doc["schema"].(float64)
	if !ok || v < 1 || v != float64(int(v)) {
		return State{}, false, fmt.Errorf("%w: missing schema", ErrInvalid)
	}
	version := int(v)
	if version > currentSchema {
		return State{}, false, ErrNewerSchema
	}
	migrated := false
	for version < currentSchema {
		if version-1 >= len(migrations) {
			return State{}, false, fmt.Errorf("%w: no migration from schema %d", ErrInvalid, version)
		}
		if err := migrations[version-1](doc); err != nil {
			return State{}, false, fmt.Errorf("migrate schema %d: %w", version, err)
		}
		version++
		doc["schema"] = version
		migrated = true
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return State{}, false, err
	}
	var st State
	if err := strictUnmarshal(b, &st); err != nil {
		return State{}, false, err
	}
	if err := validateState(&st); err != nil {
		return State{}, false, err
	}
	return st, migrated, nil
}

func (s *Store) importV1(dataDir string, now time.Time) error {
	snap, err := legacy.Read(dataDir)
	if err != nil {
		return fmt.Errorf("read v1 state: %w", err)
	}

	st := State{Schema: currentSchema, CreatedAt: now, MachineID: snap.MachineID, MachineName: snap.MachineName, Targets: []Target{}}
	if st.MachineID == "" {
		if st.MachineID, err = randomID(); err != nil {
			return err
		}
	}
	found := len(snap.Files) > 0
	if found {
		t := now
		st.UpgradedAt = &t
		imp := &Import{Layout: string(snap.Layout), AccountSource: snap.AccountSource, Files: []ImportedFile{}, Warnings: snap.Warnings}
		for _, f := range snap.Files {
			imp.Files = append(imp.Files, ImportedFile{Name: f.Name, Size: f.Size, SHA256: f.SHA256})
		}
		st.Import = imp
	}
	sec := Secrets{Schema: currentSchema, AdminPasswordHash: string(snap.PasswordHash)}
	if a := snap.Account; a != nil {
		if st.Import != nil {
			st.Import.ServerID = a.ServerID
		}
		st.Account = &Account{ServerID: a.ServerID, ServerName: a.ServerName, FRPServerAddr: a.FRPServerAddr, FRPServerPort: a.FRPServerPort, ImportedFRPUseTLS: a.FRPUseTLS, APIURL: a.APIURL, UserID: a.UserID, UserEmail: a.UserEmail}
		sec.FRPToken = a.FRPToken
	}
	if st.Targets, err = grandfatheredTargets(snap, now); err != nil {
		return err
	}
	if err := validateState(&st); err != nil {
		return fmt.Errorf("imported state: %w", err)
	}

	// secrets first: state.json marks the import as complete.
	if err := writeJSON(filepath.Join(s.dir, SecretsFile), sec); err != nil && !errors.Is(err, ErrNotDurable) {
		return err
	}
	if err := writeJSON(filepath.Join(s.dir, StateFile), st); err != nil && !errors.Is(err, ErrNotDurable) {
		return err
	}
	s.state, s.secrets = st, sec
	return nil
}

func grandfatheredTargets(snap *legacy.Snapshot, now time.Time) ([]Target, error) {
	confirmed := now
	out := []Target{}
	seenAddr := map[string]bool{}
	seenSub := map[string]bool{}
	for _, svc := range snap.Services {
		out = append(out, Target{
			LocalID: svc.LocalID, Name: svc.Name, Host: svc.Host, Port: svc.Port, IconURL: svc.IconURL,
			ServerServiceID: svc.ServerServiceID, Subdomain: svc.Subdomain, Disabled: svc.Disabled,
			Source: SourceV1Machine, Grandfathered: true, ConfirmedAt: &confirmed,
		})
		seenAddr[net.JoinHostPort(svc.Host, strconv.Itoa(svc.Port))] = true
		if svc.Subdomain != "" {
			seenSub[svc.Subdomain] = true
		}
	}
	if snap.FRPC != nil {
		for _, p := range snap.FRPC.Proxies {
			addr := net.JoinHostPort(p.LocalIP, strconv.Itoa(p.LocalPort))
			if p.LocalIP == "" || p.LocalPort < 1 || seenAddr[addr] || (p.Subdomain != "" && seenSub[p.Subdomain]) {
				continue
			}
			if len(out) >= MaxTargets {
				break
			}
			id, err := randomID()
			if err != nil {
				return nil, err
			}
			out = append(out, Target{
				LocalID: id, Name: p.Name, Host: p.LocalIP, Port: p.LocalPort, Subdomain: p.Subdomain,
				Source: SourceV1FRPC, Grandfathered: true, ConfirmedAt: &confirmed,
			})
			seenAddr[addr] = true
			if p.Subdomain != "" {
				seenSub[p.Subdomain] = true
			}
		}
	}
	return out, nil
}

func validateState(st *State) error {
	if st.Schema != currentSchema {
		return fmt.Errorf("%w: schema %d", ErrInvalid, st.Schema)
	}
	if st.MachineID == "" {
		return fmt.Errorf("%w: machine_id required", ErrInvalid)
	}
	if st.Targets == nil {
		st.Targets = []Target{}
	}
	if len(st.ServerDisableLog) > MaxTargets {
		return fmt.Errorf("%w: disable log too long", ErrInvalid)
	}
	seenHold := map[string]bool{}
	for _, h := range st.Holds {
		if !persistedHolds[h] || seenHold[h] {
			return fmt.Errorf("%w: unknown or repeated hold", ErrInvalid)
		}
		seenHold[h] = true
	}
	if len(st.Targets) > MaxTargets {
		return fmt.Errorf("%w: too many targets", ErrInvalid)
	}
	if err := validateEnrolment(st.Enrolment); err != nil {
		return err
	}
	if a := st.Account; a != nil && (a.KeyID != "" || a.DeviceID != "") && (!keyIDRe.MatchString(a.KeyID) || !uuidRe.MatchString(a.DeviceID)) {
		return fmt.Errorf("%w: account device_id and key_id must both be valid", ErrInvalid)
	}
	ids := map[string]bool{}
	for i, t := range st.Targets {
		switch {
		case t.LocalID == "" || ids[t.LocalID]:
			return fmt.Errorf("%w: target %d: missing or duplicate local_id", ErrInvalid, i)
		case t.Host == "":
			return fmt.Errorf("%w: target %d: host required", ErrInvalid, i)
		case t.Port < 1 || t.Port > 65535:
			return fmt.Errorf("%w: target %d: port out of range", ErrInvalid, i)
		case t.Source != SourceV1Machine && t.Source != SourceV1FRPC && t.Source != SourceLocal:
			return fmt.Errorf("%w: target %d: unknown source", ErrInvalid, i)
		}
		seen := map[string]bool{}
		for _, g := range t.Allowed {
			if !KnownGrants[g] || seen[g] {
				return fmt.Errorf("%w: target %d: unknown or repeated grant", ErrInvalid, i)
			}
			seen[g] = true
		}
		ids[t.LocalID] = true
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(b, '\n'), 0o600)
}

func strictUnmarshal(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: malformed JSON at offset %d", ErrInvalid, jsonOffset(err, dec))
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: malformed JSON at offset %d: trailing data", ErrInvalid, dec.InputOffset())
	}
	return nil
}

// jsonOffset locates a decode error without quoting the input.
func jsonOffset(err error, dec *json.Decoder) int64 {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return syn.Offset
	case errors.As(err, &typ):
		return typ.Offset
	}
	return dec.InputOffset()
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func cloneState(st State) State {
	out := st
	out.Targets = append([]Target(nil), st.Targets...)
	out.ServerDisableLog = append([]time.Time(nil), st.ServerDisableLog...)
	out.Holds = append([]string(nil), st.Holds...)
	out.Enrolment = cloneEnrolment(st.Enrolment)
	if out.Targets == nil {
		out.Targets = []Target{}
	}
	if st.Account != nil {
		a := *st.Account
		out.Account = &a
	}
	if st.UpgradedAt != nil {
		t := *st.UpgradedAt
		out.UpgradedAt = &t
	}
	if st.Import != nil {
		imp := *st.Import
		imp.Files = append([]ImportedFile(nil), st.Import.Files...)
		imp.Warnings = append([]string(nil), st.Import.Warnings...)
		out.Import = &imp
	}
	for i := range out.Targets {
		if c := out.Targets[i].ConfirmedAt; c != nil {
			t := *c
			out.Targets[i].ConfirmedAt = &t
		}
		out.Targets[i].Allowed = append([]string(nil), out.Targets[i].Allowed...)
		if r := out.Targets[i].ServerDisableRequestedAt; r != nil {
			t := *r
			out.Targets[i].ServerDisableRequestedAt = &t
		}
		if p := out.Targets[i].Public; p != nil {
			v := *p
			out.Targets[i].Public = &v
		}
	}
	return out
}
