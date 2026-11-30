package api

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"math/bits"
	"testing"
	"time"

	"logsentinel/internal/checkpoint"
)

// Milestone 4: four verifier nodes check each checkpoint against PostgreSQL by
// themselves and sign it; 3 of 4 (2f+1, f = 1) make an anchor. One verifier is
// Byzantine (signs with a key that is not its registered one): the quorum still
// forms from the honest three. With two verifiers down no anchor can form.
// Deleting one materialized row is then found by bisection, at the exact leaf.
func TestCheckpointQuorumAndDivergence(t *testing.T) {
	e := newEnv(t)
	const key = "test-internal-key-0001"
	e.srv.Cfg.InternalKey = key
	set := checkpoint.Set{}
	privs := map[string]ed25519.PrivateKey{}
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("verifier-%d", i)
		seed := sha256.Sum256([]byte("test " + id))
		privs[id] = ed25519.NewKeyFromSeed(seed[:])
		set[id] = privs[id].Public().(ed25519.PublicKey)
	}
	e.srv.Verifiers = set
	evil := sha256.Sum256([]byte("not my registered key"))
	privs["verifier-4"] = ed25519.NewKeyFromSeed(evil[:]) // Byzantine

	cancels := map[string]context.CancelFunc{}
	for id, priv := range privs {
		ctx, cancel := context.WithCancel(context.Background())
		cancels[id] = cancel
		w := &checkpoint.Worker{ID: id, Key: priv, Source: e.st, LogURL: e.ts.URL, InternalKey: key, Every: 20 * time.Millisecond}
		go w.Run(ctx)
	}
	defer func() {
		for _, c := range cancels {
			c()
		}
	}()

	s := uniq("demo-it-cp")
	for b := range 3 {
		e.ingest(s, 400, fmt.Sprintf("%s-%d", s, b))
	}
	if err := e.st.Barrier(context.Background()); err != nil {
		t.Fatal(err)
	}
	target := e.st.MMR().Leaves() / checkpoint.Interval * checkpoint.Interval
	deadline := time.Now().Add(90 * time.Second)
	for {
		last, _ := e.st.LastAnchorSize(context.Background())
		if last >= target {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("anchors reached %d of %d", last, target)
		}
		time.Sleep(50 * time.Millisecond)
	}
	anchors, err := e.st.Anchors(context.Background(), 1)
	if err != nil || len(anchors) == 0 {
		t.Fatal(err)
	}
	a := anchors[0]
	if n := set.CountValid(a); n < 3 {
		t.Fatalf("anchor %d has %d valid signatures, want >= 3", a.Size, n)
	}
	for _, sg := range a.Signatures {
		if sg.Verifier == "verifier-4" {
			t.Fatal("the Byzantine verifier's signature was accepted")
		}
	}
	t.Logf("anchor at %d leaves: %d valid signatures, root %s..", a.Size, set.CountValid(a), a.Root[:16])

	// Two verifiers down (plus the Byzantine one): no quorum, no new anchor.
	cancels["verifier-1"]()
	cancels["verifier-2"]()
	for b := range 3 {
		e.ingest(s, 400, fmt.Sprintf("%s-x%d", s, b))
	}
	_ = e.st.Barrier(context.Background())
	time.Sleep(time.Second)
	if last, _ := e.st.LastAnchorSize(context.Background()); last != target {
		t.Fatalf("an anchor formed at %d with only one honest verifier", last)
	}

	// Delete one materialized event behind the log's back.
	if _, err := e.st.Tamper(context.Background(), s, 777, "db_delete"); err != nil {
		t.Fatal(err)
	}
	var div struct {
		Divergent  bool   `json:"divergent"`
		Leaves     uint64 `json:"leaves_checked"`
		RoundTrips int    `json:"round_trips"`
		First      struct {
			Leaf     uint64 `json:"leaf_index"`
			Stream   string `json:"stream_id"`
			Seq      int64  `json:"seq_no"`
			Anchored string `json:"anchored"`
		} `json:"first_divergent_leaf"`
	}
	if st := e.get("/v2/divergence", &div); st != 200 {
		t.Fatalf("divergence: status %d", st)
	}
	if !div.Divergent || div.First.Stream != s || div.First.Seq != 777 {
		t.Fatalf("divergence: %+v, want %s #777", div, s)
	}
	if limit := bits.Len64(div.Leaves) + 1; div.RoundTrips > limit {
		t.Fatalf("%d round trips for %d leaves, want <= %d (log2 N + 1)", div.RoundTrips, div.Leaves, limit)
	}
	t.Logf("deleted %s #777 found at leaf %d in %d round trips over %d leaves (%s)", s, div.First.Leaf, div.RoundTrips, div.Leaves, div.First.Anchored)
}
