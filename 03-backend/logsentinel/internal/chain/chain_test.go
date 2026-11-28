package chain

import (
	"fmt"
	"testing"
)

func build(n int) []*Link {
	out := make([]*Link, 0, n)
	prevSeq, prev := int64(0), Genesis
	for i := 1; i <= n; i++ {
		l := &Link{StreamID: "auth", EventID: fmt.Sprintf("e-%d", i), OccurredAt: "2026-11-28T08:00:00.000000Z",
			Actor: "alice", Action: "auth.login", Severity: "info", Payload: `{"outcome":"success"}`}
		Seal(l, prevSeq, prev)
		prevSeq, prev = l.Seq, l.EntryHash
		out = append(out, l)
	}
	return out
}

func walk(ls []*Link) *Verifier {
	v := NewVerifier(20)
	for _, l := range ls {
		v.Check(l)
	}
	return v
}

func TestValidChain(t *testing.T) {
	v := walk(build(100))
	if v.First != nil || v.Verified != 100 {
		t.Fatalf("valid chain failed: %+v", v.First)
	}
	if len(v.Trail()) != 20 || v.Trail()[19].Seq != 100 {
		t.Fatalf("trail: %d", len(v.Trail()))
	}
}

func TestTamperScenarios(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func([]*Link) []*Link
		wantSeq  int64
		wantKind string
	}{
		{"altered actor", func(ls []*Link) []*Link { ls[41].Actor = "mallory"; return ls }, 42, "hash_mismatch"},
		{"altered payload byte", func(ls []*Link) []*Link { ls[9].Payload = `{"outcome":"failure"}`; return ls }, 10, "hash_mismatch"},
		{"deleted row", func(ls []*Link) []*Link { return append(ls[:49:49], ls[50:]...) }, 50, "seq_gap"},
		{"reordered rows", func(ls []*Link) []*Link {
			ls[19].Seq, ls[20].Seq = ls[20].Seq, ls[19].Seq
			ls[19], ls[20] = ls[20], ls[19]
			return ls
		}, 20, "link_broken"},
		{"forged + rehashed record", func(ls []*Link) []*Link {
			// Attacker edits a record AND recomputes its hash: the next link breaks.
			ls[59].Actor = "mallory"
			ls[59].EntryHash = Compute(ls[59])
			return ls
		}, 61, "link_broken"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := walk(tc.mutate(build(100)))
			if v.First == nil || v.First.Seq != tc.wantSeq || v.First.Kind != tc.wantKind {
				t.Fatalf("want %s at %d, got %+v", tc.wantKind, tc.wantSeq, v.First)
			}
			if v.Verified != tc.wantSeq-1 {
				t.Fatalf("verified=%d", v.Verified)
			}
		})
	}
}
