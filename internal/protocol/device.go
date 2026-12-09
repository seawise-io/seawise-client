package protocol

import (
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"slices"
)

// Registry key status values.
const (
	StatusActive  = "active"
	StatusNext    = "next"
	StatusRevoked = "revoked"
)

// RegistryEntry is what a verifier knows about a device key.
type RegistryEntry struct {
	ServerID  string
	PublicKey ed25519.PublicKey
	// Status is "active" for a usable key; anything else is refused.
	Status string
	// ValidFrom is when the key was registered (unix seconds).
	ValidFrom int64
}

// registryKey finds the signing key of t and verifies the signature. Status
// is left to the caller, so only the key holder learns that a key was
// revoked.
func registryKey(t *jws, lookup func(string) (RegistryEntry, bool)) (RegistryEntry, error) {
	e, ok := lookup(t.kid)
	if !ok || KeyID(e.PublicKey) != t.kid {
		return RegistryEntry{}, fail(CodeUnknownKey, "key is not registered")
	}
	if err := CheckPublicKey(e.PublicKey); err != nil {
		return RegistryEntry{}, fail(CodeUnknownKey, "registry key is invalid")
	}
	if err := t.verify(e.PublicKey); err != nil {
		return RegistryEntry{}, err
	}
	return e, nil
}

// Rotation replaces a device key: two tokens over the same payload, signed
// by the old and the new key.
type Rotation struct {
	Statement string `json:"statement"`
	PoP       string `json:"pop"`
}

// RotationClaims are the shared payload of a rotation.
type RotationClaims struct {
	ServerID string          `json:"server_id"`
	OldKID   string          `json:"old_kid"`
	NewJWK   json.RawMessage `json:"new_jwk"`
	IAT      int64           `json:"iat"`
}

var rotationMembers = []string{"server_id", "old_kid", "new_jwk", "iat"}

// RotationResult is a verified rotation.
type RotationResult struct {
	ServerID  string
	OldKeyID  string
	NewKeyID  string
	NewPublic ed25519.PublicKey
	IAT       int64
}

// RotationCheck is what the verifier knows about the requesting server.
type RotationCheck struct {
	ServerID string
	Lookup   func(kid string) (RegistryEntry, bool)
	// PreviousKeyIDs are every key ID ever registered for the server; a
	// rotation back to one of them is refused.
	PreviousKeyIDs []string
}

// NewRotation signs a rotation from oldKey to newKey.
func NewRotation(oldKey, newKey crypto.Signer, serverID string, iat int64) (Rotation, error) {
	oldPub, err := signerPublic(oldKey)
	if err != nil {
		return Rotation{}, err
	}
	newPub, err := signerPublic(newKey)
	if err != nil {
		return Rotation{}, err
	}
	if oldPub.Equal(newPub) {
		return Rotation{}, fail(CodeBadKey, "new key equals old key")
	}
	if err := checkServerID(serverID); err != nil {
		return Rotation{}, err
	}
	if err := checkTime("iat", iat); err != nil {
		return Rotation{}, err
	}
	c := RotationClaims{ServerID: serverID, OldKID: KeyID(oldPub), NewJWK: mustJSON(PublicJWK(newPub)), IAT: iat}
	st, err := signJWS(oldKey, TypRotate, false, c)
	if err != nil {
		return Rotation{}, err
	}
	pop, err := signJWS(newKey, TypRotatePoP, false, c)
	if err != nil {
		return Rotation{}, err
	}
	return Rotation{Statement: st, PoP: pop}, nil
}

// ParseRotation decodes the JSON form of a rotation.
func ParseRotation(b []byte) (Rotation, error) {
	if len(b) > 2*maxTokenSize+64 {
		return Rotation{}, fail(CodeTooLarge, "rotation too large")
	}
	var r Rotation
	if err := decodeObject(b, &r, []string{"statement", "pop"}); err != nil {
		return Rotation{}, err
	}
	return r, nil
}

// VerifyRotation checks a rotation sent by the server in c.
func VerifyRotation(r Rotation, c RotationCheck) (*RotationResult, error) {
	st, err := parseJWS(r.Statement, TypRotate, "kid", maxTokenSize)
	if err != nil {
		return nil, err
	}
	pop, err := parseJWS(r.PoP, TypRotatePoP, "kid", maxTokenSize)
	if err != nil {
		return nil, err
	}
	if st.payloadB64 != pop.payloadB64 {
		return nil, fail(CodeMalformed, "statement and pop payloads differ")
	}
	old, err := registryKey(st, c.Lookup)
	if err != nil {
		return nil, err
	}
	// A retry after the server accepted is refused too: the agent then
	// proves the pending key instead.
	if old.Status != StatusActive {
		return nil, fail(CodeKeyRevoked, "key is not active")
	}
	var cl RotationClaims
	if err := decodeObject(st.payload, &cl, rotationMembers); err != nil {
		return nil, err
	}
	if err := checkServerID(cl.ServerID); err != nil {
		return nil, err
	}
	if err := checkTime("iat", cl.IAT); err != nil {
		return nil, err
	}
	if cl.OldKID != st.kid {
		return nil, fail(CodeMalformed, "old_kid differs from kid")
	}
	if cl.ServerID != c.ServerID || old.ServerID != c.ServerID {
		return nil, fail(CodeWrongServer, "rotation is for another server")
	}
	newPub, err := parseJWK(cl.NewJWK)
	if err != nil {
		return nil, err
	}
	if newPub.Equal(old.PublicKey) {
		return nil, fail(CodeBadKey, "new key equals old key")
	}
	newKID := KeyID(newPub)
	if slices.Contains(c.PreviousKeyIDs, newKID) {
		return nil, fail(CodeBadKey, "new key was registered before")
	}
	if pop.kid != newKID {
		return nil, fail(CodeMalformed, "pop kid is not the new key")
	}
	if err := pop.verify(newPub); err != nil {
		return nil, err
	}
	return &RotationResult{ServerID: cl.ServerID, OldKeyID: st.kid, NewKeyID: newKID, NewPublic: newPub, IAT: cl.IAT}, nil
}
