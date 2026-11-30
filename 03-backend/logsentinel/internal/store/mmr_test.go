package store

import (
	"bytes"
	"math"
	"strings"
	"testing"

	"logsentinel/internal/chain"
)

func link() *chain.Link {
	return &chain.Link{StreamID: "demo-auth", Seq: 1, EventID: "e-1", OccurredAt: "2026-11-30T10:00:00.000000Z",
		Actor: "ab", Action: "c", Severity: "info", Payload: `{"ip":"10.0.0.1"}`}
}

func TestCanonicalEventUnambiguous(t *testing.T) {
	a, b := link(), link()
	if !bytes.Equal(CanonicalEvent(a), CanonicalEvent(b)) {
		t.Fatal("equal links give different bytes")
	}
	// Moving a character across a field boundary must change the encoding.
	b.Actor, b.Action = "a", "bc"
	if bytes.Equal(CanonicalEvent(a), CanonicalEvent(b)) {
		t.Fatal(`actor "ab"/action "c" encodes like "a"/"bc"`)
	}
	c := link()
	c.Seq = 256
	if bytes.Equal(CanonicalEvent(a), CanonicalEvent(c)) {
		t.Fatal("seq 1 and 256 encode alike")
	}
	for _, mutate := range []func(l *chain.Link){
		func(l *chain.Link) { l.StreamID = "demo-autx" },
		func(l *chain.Link) { l.EventID = "e-2" },
		func(l *chain.Link) { l.OccurredAt = "2026-11-30T10:00:00.000001Z" },
		func(l *chain.Link) { l.Severity = "warn" },
		func(l *chain.Link) { l.Payload = `{"ip":"10.0.0.2"}` },
	} {
		d := link()
		mutate(d)
		if bytes.Equal(CanonicalEvent(a), CanonicalEvent(d)) {
			t.Fatalf("a changed field did not change the encoding: %+v", d)
		}
	}
}

func TestLeafRefRoundTrip(t *testing.T) {
	long := strings.Repeat("s", 64)
	for _, c := range []struct {
		stream string
		seq    int64
	}{{"demo-auth", 0}, {long, math.MaxInt64}, {"x", 42}} {
		b := encodeLeafRef(c.stream, c.seq)
		if len(b) > 79 {
			t.Fatalf("ref for %q is %d bytes, limit 79", c.stream, len(b))
		}
		s, q, err := decodeLeafRef(b)
		if err != nil || s != c.stream || q != c.seq {
			t.Fatalf("round trip %q/%d: %q/%d, %v", c.stream, c.seq, s, q, err)
		}
		if _, _, err := decodeLeafRef(b[:len(b)-1]); err == nil {
			t.Fatalf("truncated ref accepted")
		}
	}
	if _, _, err := decodeLeafRef(nil); err == nil {
		t.Fatal("empty ref accepted")
	}
}
