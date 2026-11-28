// Package chain implements LogSentinel's tamper-evident hash chain:
//
//	entry_hash = SHA256( prev_hash | stream_id | event_id | occurred_at_utc |
//	                     actor | action | severity | canonical_payload_json )
//
// Every record commits to its predecessor, so altering, deleting or
// reordering any record breaks the link at that point and every link after it.
// The '|' separator is unambiguous because the ingest validator forbids '|'
// in every field except the (JSON-escaped, last) payload.
package chain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Genesis is the prev_hash of the first record in every stream.
var Genesis = strings.Repeat("0", 64)

// Link is the hashed portion of an event plus its chain metadata.
type Link struct {
	StreamID   string `json:"stream_id"`
	Seq        int64  `json:"seq_no"`
	EventID    string `json:"event_id"`
	OccurredAt string `json:"occurred_at"` // canon.Time format
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	Severity   string `json:"severity"`
	Payload    string `json:"payload"` // canonical JSON
	PrevHash   string `json:"prev_hash"`
	EntryHash  string `json:"entry_hash"`
}

// Compute returns the entry hash for l (ignoring l.EntryHash).
func Compute(l *Link) string {
	h := sha256.New()
	for i, part := range []string{l.PrevHash, l.StreamID, l.EventID, l.OccurredAt, l.Actor, l.Action, l.Severity, l.Payload} {
		if i > 0 {
			h.Write([]byte{'|'})
		}
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Seal fills PrevHash/Seq/EntryHash for l as the successor of (prevSeq, prevHash).
func Seal(l *Link, prevSeq int64, prevHash string) {
	l.Seq = prevSeq + 1
	l.PrevHash = prevHash
	l.EntryHash = Compute(l)
}

// Break describes the first point where the chain stops verifying.
type Break struct {
	Seq     int64  `json:"seq_no"`
	EventID string `json:"event_id,omitempty"`
	Kind    string `json:"kind"` // hash_mismatch | link_broken | seq_gap | payload_mismatch | storage_corrupt | head_mismatch | divergence
	Reason  string `json:"reason"`
}

// LinkStatus is used by the UI to draw the chain.
type LinkStatus struct {
	Seq       int64  `json:"seq_no"`
	EntryHash string `json:"entry_hash"`
	PrevHash  string `json:"prev_hash"`
	Status    string `json:"status"` // ok | broken | untrusted
}

// Verifier walks a chain from seq 1 upwards.
type Verifier struct {
	next     int64
	lastHash string
	Verified int64  // records verified before the first break
	Scanned  int64  // records read in total
	First    *Break // first break, nil while valid
	trail    []LinkStatus
	trailCap int
	after    int
}

// NewVerifier starts a walk at the genesis block. trail keeps the last N link
// statuses (and a window around the first break) for display.
func NewVerifier(trail int) *Verifier {
	return &Verifier{next: 1, lastHash: Genesis, trailCap: trail}
}

// LastHash is the entry hash of the last verified record.
func (v *Verifier) LastHash() string { return v.lastHash }

// Check verifies the next record. It returns false once the chain is broken.
func (v *Verifier) Check(l *Link) bool {
	v.Scanned++
	if v.First != nil {
		v.record(l, "untrusted")
		return false
	}
	switch {
	case l.Seq != v.next:
		v.fail(l, Break{Seq: v.next, Kind: "seq_gap", Reason: fmt.Sprintf("expected seq %d but found %d: record(s) deleted or reordered", v.next, l.Seq)})
	case l.PrevHash != v.lastHash:
		v.fail(l, Break{Seq: l.Seq, EventID: l.EventID, Kind: "link_broken", Reason: "prev_hash does not match the previous record's entry_hash"})
	case Compute(l) != l.EntryHash:
		v.fail(l, Break{Seq: l.Seq, EventID: l.EventID, Kind: "hash_mismatch", Reason: "recomputed entry_hash differs: record contents were altered"})
	default:
		v.Verified++
		v.next++
		v.lastHash = l.EntryHash
		v.record(l, "ok")
		return true
	}
	return false
}

// Reject marks l as the first broken record for a reason detected outside
// the hash rules (e.g. JSONB payload no longer matches the hashed payload).
func (v *Verifier) Reject(l *Link, b Break) {
	v.Scanned++
	if v.First != nil {
		v.record(l, "untrusted")
		return
	}
	v.fail(l, b)
}

// Fail records an externally detected break (e.g. storage corruption).
func (v *Verifier) Fail(b Break) {
	if v.First == nil {
		v.First = &b
	}
}

func (v *Verifier) fail(l *Link, b Break) {
	v.First = &b
	v.record(l, "broken")
}

func (v *Verifier) record(l *Link, status string) {
	if v.trailCap <= 0 {
		return
	}
	if status == "untrusted" {
		if v.after >= v.trailCap/2 {
			return
		}
		v.after++
	}
	v.trail = append(v.trail, LinkStatus{Seq: l.Seq, EntryHash: l.EntryHash, PrevHash: l.PrevHash, Status: status})
	switch {
	case status == "broken":
		// keep half a window of context before the break, half after it
		if keep := v.trailCap / 2; len(v.trail) > keep+1 {
			v.trail = append([]LinkStatus(nil), v.trail[len(v.trail)-keep-1:]...)
		}
	case v.First == nil && len(v.trail) > 2*v.trailCap:
		v.trail = append([]LinkStatus(nil), v.trail[len(v.trail)-v.trailCap:]...)
	}
}

// Trail returns the recorded link statuses (at most trailCap).
func (v *Verifier) Trail() []LinkStatus {
	if v.First == nil && len(v.trail) > v.trailCap {
		return v.trail[len(v.trail)-v.trailCap:]
	}
	return v.trail
}
