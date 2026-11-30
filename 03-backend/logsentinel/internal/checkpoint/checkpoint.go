// Package checkpoint is v2 Module II milestone 4: checkpoint anchors.
//
// Every 1,000 MMR leaves the log node proposes {size, MMR root, log XOR}.
// Each verifier node checks the proposal against PostgreSQL by itself:
//
//   - the MMR root recomputed from the leaf hashes PostgreSQL holds
//     (mmr_leaves) must equal the log's root, and
//   - PostgreSQL's XOR of the materialized entry_hash values of leaves
//     [0, size) must equal the log's XOR of the entries it committed.
//
// Only then does it sign "LS2-CHECKPOINT\n<size>\n<root>\n<pg_xor>" with its
// own Ed25519 key. An anchor needs 2f+1 valid signatures out of 3f+1
// verifiers (3 of 4): a set of individual signatures (a quorum certificate)
// rather than a threshold scheme; anyone can check it with the public keys.
package checkpoint

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// Interval is the spec's "every 1,000 events".
const Interval = 1000

// Message is what a verifier signs.
func Message(size uint64, root, pgXOR string) []byte {
	return []byte("LS2-CHECKPOINT\n" + strconv.FormatUint(size, 10) + "\n" + root + "\n" + pgXOR)
}

// Sig is one verifier's signature (base64).
type Sig struct {
	Verifier  string `json:"verifier"`
	Signature string `json:"signature"`
}

// Anchor is a quorum-signed checkpoint.
type Anchor struct {
	Size       uint64    `json:"size"`
	Root       string    `json:"root"`
	PGXOR      string    `json:"pg_xor"`
	Signatures []Sig     `json:"signatures"`
	CreatedAt  time.Time `json:"created_at"`
}

// Proposal is what the log node asks verifiers to sign.
type Proposal struct {
	Size   uint64 `json:"size"`
	Root   string `json:"root"`
	LogXOR string `json:"log_xor"`
}

// Verifier is a verifier's identity: id and public key.
type Verifier struct {
	ID        string            `json:"id"`
	PublicKey string            `json:"public_key"`
	Pub       ed25519.PublicKey `json:"-"`
}

// Set is the configured verifiers.
type Set map[string]ed25519.PublicKey

// ParseVerifiers reads the "verifiers" list of a keyring JSON document.
func ParseVerifiers(raw []byte) (Set, error) {
	var f struct {
		Verifiers []Verifier `json:"verifiers"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	set := Set{}
	for _, v := range f.Verifiers {
		pub, err := hex.DecodeString(v.PublicKey)
		if v.ID == "" || err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("verifier %q: id and a 32-byte hex public_key are required", v.ID)
		}
		set[v.ID] = pub
	}
	return set, nil
}

// Quorum is 2f+1 for n = 3f+1 verifiers (f = (n-1)/3).
func Quorum(n int) int { return 2*((n-1)/3) + 1 }

// Valid reports whether sig is a valid signature by verifier on the message.
func (s Set) Valid(sig Sig, size uint64, root, pgXOR string) bool {
	pub, ok := s[sig.Verifier]
	if !ok {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(sig.Signature)
	return err == nil && ed25519.Verify(pub, Message(size, root, pgXOR), b)
}

// CountValid counts distinct verifiers with a valid signature on a.
func (s Set) CountValid(a Anchor) int {
	seen := map[string]bool{}
	for _, sig := range a.Signatures {
		if !seen[sig.Verifier] && s.Valid(sig, a.Size, a.Root, a.PGXOR) {
			seen[sig.Verifier] = true
		}
	}
	return len(seen)
}
