package appsync

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/seawise/client/internal/store"
)

// runEngine runs a fresh engine over st with real time, as the agent does.
func runEngine(t *testing.T, st *store.Store, api *fakeAPI) *Engine {
	t.Helper()
	e, err := New(Config{Store: st, Carrier: api})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = e.Run(ctx, func() bool { return st.State().Account != nil })
	}()
	t.Cleanup(func() { cancel(); <-done })
	return e
}

func waitRoutable(t *testing.T, st *store.Store, api *fakeAPI, e *Engine, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ok := len(api.live()) == n && e.Listed() && e.Status().Adopted
		for _, tg := range st.State().Targets {
			a := func() *fakeApp { api.mu.Lock(); defer api.mu.Unlock(); return api.byLocal(tg.LocalID) }()
			ok = ok && a != nil && tg.ServerServiceID == a.ID && tg.Subdomain == a.Subdomain
		}
		if ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("apps not routable: server %+v targets %+v status %+v", api.live(), st.State().Targets, e.Status())
}

// pairTo stores a new pairing as the pairer does and wakes the engine as
// the agent's pairing hook does.
func pairTo(t *testing.T, st *store.Store, e *Engine, serverID string) {
	t.Helper()
	err := st.Update(func(s *store.State) error {
		s.Account = &store.Account{ServerID: serverID, APIURL: "https://api.example.test",
			DeviceID: "d0000000-0000-4000-8000-000000000001", KeyID: strings.Repeat("A", 43)}
		for i := range s.Targets {
			s.Targets[i].ServerServiceID, s.Targets[i].Subdomain = "", ""
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e.Kick()
}

func TestRunRegistersAppsAfterRepair(t *testing.T) {
	st := newStore(t, t.TempDir(), app("Media", "192.168.1.20", 8096), app("Wiki", "192.168.1.21", 8080))
	api := newFakeAPI()
	e := runEngine(t, st, api)
	waitRoutable(t, st, api, e, 2)

	// Disconnect: the account goes, the apps stay; the engine is idle
	// until its next list, a list period away.
	err := st.Update(func(s *store.State) error {
		s.Account, s.Import = nil, nil
		for i := range s.Targets {
			s.Targets[i].ServerServiceID, s.Targets[i].Subdomain = "", ""
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e.Kick()
	deadline := time.Now().Add(5 * time.Second)
	for e.Status().Mode != ModeOff {
		if time.Now().After(deadline) {
			t.Fatal("app sync still on after disconnect")
		}
		time.Sleep(20 * time.Millisecond)
	}
	api.mu.Lock()
	old := len(api.apps)
	api.apps = nil
	api.mu.Unlock()

	pairTo(t, st, e, otherServer)
	waitRoutable(t, st, api, e, old)
}

func TestRunRegistersAppsAddedBeforePairing(t *testing.T) {
	st, err := store.Open(t.TempDir(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	api := newFakeAPI()
	e := runEngine(t, st, api)
	for _, a := range []string{"Media", "Wiki"} {
		if _, err := e.Add(a, "192.168.1.20", 8096); err != nil {
			t.Fatal(err)
		}
	}
	pairTo(t, st, e, testServer)
	waitRoutable(t, st, api, e, 2)
}
