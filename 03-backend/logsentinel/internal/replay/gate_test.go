package replay

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tests need a Valkey (or Redis) server:
//
//	LS_TEST_VALKEY_ADDR=127.0.0.1:6380 go test ./internal/replay/
//
// Every test uses its own key prefix, so it never touches the app's gate.
func newGate(t *testing.T) *Gate {
	t.Helper()
	addr := os.Getenv("LS_TEST_VALKEY_ADDR")
	if addr == "" {
		t.Skip("LS_TEST_VALKEY_ADDR not set")
	}
	g, err := NewGate(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	g.Prefix = fmt.Sprintf("rgtest:%d", time.Now().UnixNano())
	t.Cleanup(g.Close)
	return g
}

var t0 = time.UnixMilli(1_796_000_000_000)

func admit(t *testing.T, g *Gate, id string, at time.Time) bool {
	t.Helper()
	ok, err := g.Admit(context.Background(), id, at)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestAdmitOnceThenReplay(t *testing.T) {
	g := newGate(t)
	if !admit(t, g, "agent-v2/nonce-1", t0) {
		t.Fatal("first use refused")
	}
	if admit(t, g, "agent-v2/nonce-1", t0.Add(time.Second)) {
		t.Fatal("replay admitted")
	}
	if !admit(t, g, "agent-v2/nonce-2", t0) {
		t.Fatal("a different nonce refused")
	}
}

// Two API nodes (two gates on one Valkey) race the same nonce from 64
// goroutines: the Lua script is atomic, so exactly one request gets in.
func TestConcurrentNodesExactlyOneWins(t *testing.T) {
	a := newGate(t)
	b, err := NewGate(context.Background(), os.Getenv("LS_TEST_VALKEY_ADDR"))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	b.Prefix = a.Prefix
	for round := range 20 {
		id := fmt.Sprintf("agent-v2/race-%d", round)
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := range 64 {
			g := a
			if i%2 == 1 {
				g = b
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if ok, err := g.Admit(context.Background(), id, t0); err == nil && ok {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("round %d: %d requests admitted, want exactly 1", round, wins.Load())
		}
	}
}

func TestStrict120SecondWindow(t *testing.T) {
	g := newGate(t)
	at := t0.Add(5 * time.Second) // mid-bucket
	admit(t, g, "agent-v2/window", at)
	for _, d := range []time.Duration{10 * time.Second, 60 * time.Second, 120 * time.Second} {
		if admit(t, g, "agent-v2/window", at.Add(d)) {
			t.Fatalf("replay %v later admitted: must be remembered for 120 s", d)
		}
	}
	if !admit(t, g, "agent-v2/window", at.Add(135*time.Second)) {
		t.Fatal("still refused after the window: the gate must not grow forever")
	}
}

// A tiny filter (16 buckets x 4 slots) overflows almost at once: the
// homeless fingerprints go to the Bloom filter, and no id is ever forgotten.
func TestOverflowGoesToBloomNeverForgets(t *testing.T) {
	g := newGate(t)
	g.NB, g.MaxKicks, g.Partitions = 16, 50, 1
	const n = 300
	for i := range n {
		if !admit(t, g, fmt.Sprintf("agent-v2/ovf-%d", i), t0) {
			// a Bloom false positive on a fresh id is allowed; count it below
			continue
		}
	}
	if g.BloomInserts.Load() == 0 {
		t.Fatal("expected overflow into the Bloom filter")
	}
	for i := range n {
		if admit(t, g, fmt.Sprintf("agent-v2/ovf-%d", i), t0.Add(time.Second)) {
			t.Fatalf("id %d forgotten after overflow (false negative)", i)
		}
	}
	t.Logf("%d of %d inserts overflowed to Bloom", g.BloomInserts.Load(), n)
}

func TestFalsePositiveRate(t *testing.T) {
	g := newGate(t)
	const n = 4000
	for i := range n {
		admit(t, g, fmt.Sprintf("agent-v2/seen-%d", i), t0)
	}
	fps := 0
	for i := range n {
		if !admit(t, g, fmt.Sprintf("agent-v2/fresh-%d", i), t0) {
			fps++
		}
	}
	t.Logf("false positives: %d of %d fresh ids", fps, n)
	if fps > 1 {
		t.Fatalf("%d false positives in %d fresh ids", fps, n)
	}
}

func TestUnavailableValkeyIsAnError(t *testing.T) {
	g := &Gate{Prefix: "rg", Partitions: 16, NB: 4096, MaxKicks: 500, BloomBits: 1 << 17, p: newPool("127.0.0.1:1", 1)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if ok, err := g.Admit(ctx, "agent-v2/x", t0); err == nil || ok {
		t.Fatalf("got ok=%v err=%v: an unreachable gate must fail closed", ok, err)
	}
}
