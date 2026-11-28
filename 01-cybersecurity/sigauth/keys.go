package sigauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// Scope is a coarse permission. Credentials are deliberately split so that a
// stolen ingest credential can append events but can never read, audit,
// tamper with or delete the log.
type Scope string

const (
	ScopeIngest Scope = "ingest" // append events (signed requests only)
	ScopeRead   Scope = "read"   // query events, anomalies, timelines
	ScopeAudit  Scope = "audit"  // run hash-chain verification
	ScopeLab    Scope = "lab"    // run attack scenarios / tamper demo streams
	ScopeAdmin  Scope = "admin"  // manage workbench users
)

var knownScopes = map[Scope]bool{ScopeIngest: true, ScopeRead: true, ScopeAudit: true, ScopeLab: true, ScopeAdmin: true}

// Key is one credential.
type Key struct {
	ID     string  `json:"id"`
	Secret string  `json:"secret"`
	Scopes []Scope `json:"scopes"`
	// Bearer allows the secret to be presented as "Authorization: Bearer <secret>"
	// for read-only browser use. Ingest always requires an HMAC signature.
	Bearer bool `json:"bearer"`
}

// Has reports whether the key carries scope s.
func (k *Key) Has(s Scope) bool {
	for _, x := range k.Scopes {
		if x == s {
			return true
		}
	}
	return false
}

// Keyring is an immutable set of credentials.
type Keyring struct {
	byID     map[string]*Key
	byBearer map[[32]byte]*Key
}

// NewKeyring validates keys and builds lookup tables.
func NewKeyring(keys []Key) (*Keyring, error) {
	kr := &Keyring{byID: map[string]*Key{}, byBearer: map[[32]byte]*Key{}}
	for i := range keys {
		k := keys[i]
		if k.ID == "" || len(k.Secret) < 16 {
			return nil, fmt.Errorf("key %q: id required and secret must be >= 16 chars", k.ID)
		}
		if _, dup := kr.byID[k.ID]; dup {
			return nil, fmt.Errorf("duplicate key id %q", k.ID)
		}
		for _, s := range k.Scopes {
			if !knownScopes[s] {
				return nil, fmt.Errorf("key %q: unknown scope %q", k.ID, s)
			}
		}
		kr.byID[k.ID] = &k
		if k.Bearer {
			kr.byBearer[sha256.Sum256([]byte(k.Secret))] = &k
		}
	}
	return kr, nil
}

// LoadKeyring reads {"keys":[...]} from a JSON file.
func LoadKeyring(path string) (*Keyring, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	kr, err := ParseKeyring(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return kr, nil
}

// ParseKeyring parses {"keys":[...]} JSON (e.g. from a secret environment variable).
func ParseKeyring(raw []byte) (*Keyring, error) {
	var f struct {
		Keys []Key `json:"keys"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parse keyring: %w", err)
	}
	return NewKeyring(f.Keys)
}

// Lookup returns the key with the given id.
func (kr *Keyring) Lookup(id string) (*Key, bool) {
	k, ok := kr.byID[id]
	return k, ok
}

// LookupBearer resolves a bearer token. Tokens are compared by SHA-256 digest
// (map lookup) followed by a constant-time comparison of the full secret.
func (kr *Keyring) LookupBearer(token string) (*Key, bool) {
	k, ok := kr.byBearer[sha256.Sum256([]byte(token))]
	if !ok || subtle.ConstantTimeCompare([]byte(k.Secret), []byte(token)) != 1 {
		return nil, false
	}
	return k, true
}

// IDs lists key ids (for diagnostics; never secrets).
func (kr *Keyring) IDs() []string {
	out := make([]string, 0, len(kr.byID))
	for id := range kr.byID {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
