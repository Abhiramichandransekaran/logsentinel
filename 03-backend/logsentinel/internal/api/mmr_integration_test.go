package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"logsentinel/internal/sim"
	"logsentinel/internal/store"
	"mmr"
)

// leafCheck asserts that event (stream, seq) has an mmr_leaves row whose hash
// is LeafHash(index, CanonicalEvent(event)) and equals the tree's leaf.
func leafCheck(t *testing.T, e *env, stream string, seq int64) uint64 {
	t.Helper()
	ctx := context.Background()
	if err := e.st.Barrier(ctx); err != nil {
		t.Fatal(err)
	}
	idx, ok, err := e.st.LeafFor(ctx, stream, seq)
	if err != nil || !ok {
		t.Fatalf("%s/%d: no MMR leaf (%v)", stream, seq, err)
	}
	link, err := e.st.EventLink(ctx, stream, seq)
	if err != nil || link == nil {
		t.Fatalf("%s/%d: event not found (%v)", stream, seq, err)
	}
	want := mmr.LeafHash(idx, store.CanonicalEvent(link))
	var rowHash string
	if err := e.st.Pool.QueryRow(ctx, `SELECT leaf_hash FROM mmr_leaves WHERE leaf_index = $1`, int64(idx)).Scan(&rowHash); err != nil {
		t.Fatal(err)
	}
	if rowHash != hex.EncodeToString(want[:]) {
		t.Fatalf("%s/%d: row hash %s, want %s", stream, seq, rowHash, want)
	}
	node, err := e.st.MMR().Node(mmr.LeafPos(idx))
	if err != nil || node != want {
		t.Fatalf("%s/%d: tree leaf %v (%v), want %v", stream, seq, node, err, want)
	}
	return idx
}

func TestMMRIngestAppendsLeaves(t *testing.T) {
	e := newEnv(t)
	s := uniq("demo-it-mmr-")
	before := e.st.MMR().Leaves()
	for b := 0; b < 3; b++ {
		e.ingest(s, 20, fmt.Sprintf("%s-b%d", s, b))
	}
	if got := e.st.MMR().Leaves() - before; got != 60 {
		t.Fatalf("tree grew by %d leaves, want 60", got)
	}
	for seq := int64(1); seq <= 60; seq++ {
		leafCheck(t, e, s, seq)
	}
}

func TestMMRConcurrentIngest(t *testing.T) {
	e := newEnv(t)
	base := uniq("demo-it-mmr-c")
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			s := fmt.Sprintf("%s-%d", base, g)
			for b := 0; b < 5; b++ {
				body, _ := json.Marshal(sim.Batch{StreamID: s, Events: sim.Simple(time.Now(), fmt.Sprintf("%s-b%d", s, b), 0, 10)})
				r, err := e.agent.Ingest(context.Background(), fmt.Sprintf("%s-b%d", s, b), body)
				if err != nil || r.Status != 201 {
					errs <- fmt.Errorf("ingest %s: %v %d", s, err, r.Status)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := e.st.Barrier(ctx); err != nil { // the projector fills PostgreSQL asynchronously
		t.Fatal(err)
	}
	var n, maxIdx int64
	if err := e.st.Pool.QueryRow(ctx, `SELECT count(*), coalesce(max(leaf_index), -1) FROM mmr_leaves`).Scan(&n, &maxIdx); err != nil {
		t.Fatal(err)
	}
	if size := int64(e.st.MMR().Leaves()); n != size || maxIdx != size-1 {
		t.Fatalf("mmr_leaves: %d rows, max index %d; tree size %d: rows must tile [0, size)", n, maxIdx, size)
	}
	for g := 0; g < 8; g++ {
		s := fmt.Sprintf("%s-%d", base, g)
		var rows int64
		e.st.Pool.QueryRow(ctx, `SELECT count(*) FROM mmr_leaves WHERE stream_id = $1`, s).Scan(&rows)
		if rows != 50 {
			t.Fatalf("%s: %d leaf rows, want 50 (one per event)", s, rows)
		}
		for seq := int64(1); seq <= 50; seq++ {
			leafCheck(t, e, s, seq)
		}
	}
}

func TestMMRRebuildFromDatabase(t *testing.T) {
	e := newEnv(t)
	s := uniq("demo-it-mmr-r")
	e.ingest(s, 25, s+"-a")
	head := e.st.MMR().Head()
	e.ts.Close()
	e.st.Close()
	e.dataDir = t.TempDir() // the disk is gone (Render free plan restart)
	e.open()
	if got := e.st.MMR().Head(); got != head {
		t.Fatalf("after rebuild: head %+v, want %+v", got, head)
	}
	if st := e.st.MMRStatus(); st.Startup.Rebuilt != head.Size {
		t.Fatalf("Startup.Rebuilt = %d, want %d", st.Startup.Rebuilt, head.Size)
	}
	for seq := int64(1); seq <= 25; seq++ {
		leafCheck(t, e, s, seq)
	}
}

// Module II changed the contract of Module I: the log is the source of truth,
// so when it cannot take an append the ingest is refused, never acknowledged
// with the events only in PostgreSQL. A retry after restart writes them once.
func TestLogFailureRefusesIngest(t *testing.T) {
	e := newEnv(t)
	s := uniq("demo-it-mmr-f")
	e.ingest(s, 5, s+"-a")
	if err := e.st.CloseMMR(); err != nil { // the log becomes unavailable
		t.Fatal(err)
	}
	body, _ := json.Marshal(sim.Batch{StreamID: s, Events: sim.Simple(time.Now(), s+"-b", 0, 3)})
	r, err := e.agent.Ingest(context.Background(), s+"-b", body)
	if err != nil || r.Status != http.StatusInternalServerError {
		t.Fatalf("ingest with the log down: %v %d %s, want 500", err, r.Status, r.Body)
	}
	if f := e.st.MMRStatus().AppendFailures; f != 1 {
		t.Fatalf("AppendFailures = %d, want 1", f)
	}
	if err := e.st.Barrier(context.Background()); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = e.st.Pool.QueryRow(context.Background(), `SELECT count(*) FROM events WHERE stream_id = $1`, s).Scan(&n)
	if n != 5 {
		t.Fatalf("%d events in PostgreSQL, want 5: a refused batch must not be materialized", n)
	}
	e.ts.Close()
	e.st.Close()
	e.open()
	r, err = e.agent.Ingest(context.Background(), s+"-b", body) // the client retries
	if err != nil || r.Status != http.StatusCreated {
		t.Fatalf("retry after restart: %v %d %s", err, r.Status, r.Body)
	}
	for seq := int64(1); seq <= 8; seq++ {
		leafCheck(t, e, s, seq)
	}
}

// PostgreSQL is filled asynchronously from the log: with the projector stopped,
// an ingest is still acknowledged (it is durable in the WAL and the tree) and
// PostgreSQL does not have it yet; after a restart the projector applies it,
// exactly once, however often the node restarts.
func TestProjectionAsyncAndExactlyOnce(t *testing.T) {
	e := newEnv(t)
	s := uniq("demo-it-proj")
	e.st.StopProjector()
	body, _ := json.Marshal(sim.Batch{StreamID: s, Events: sim.Simple(time.Now(), s, 0, 7)})
	r, err := e.agent.Ingest(context.Background(), s+"-a", body)
	if err != nil || r.Status != http.StatusCreated {
		t.Fatalf("ingest: %v %d %s", err, r.Status, r.Body)
	}
	count := func(q string) int {
		var n int
		if err := e.st.Pool.QueryRow(context.Background(), q, s).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT count(*) FROM events WHERE stream_id = $1`); n != 0 {
		t.Fatalf("%d rows in PostgreSQL with the projector stopped, want 0", n)
	}
	if lag := e.st.ProjectionStatus().Lag; lag == 0 {
		t.Fatal("projection lag 0 with an unapplied record")
	}
	for range 2 { // restart twice: the record must be applied once
		e.ts.Close()
		e.st.Close()
		e.open()
	}
	if n := count(`SELECT count(*) FROM events WHERE stream_id = $1`); n != 7 {
		t.Fatalf("%d rows after restarts, want 7", n)
	}
	if n := count(`SELECT count(*) FROM mmr_leaves WHERE stream_id = $1`); n != 7 {
		t.Fatalf("%d mmr_leaves rows, want 7", n)
	}
	// The same Idempotency-Key replays the stored response; nothing is written twice.
	r2, _ := e.agent.Ingest(context.Background(), s+"-a", body)
	if r2.Status != http.StatusCreated || r2.Header.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("retry: %d replayed=%q", r2.Status, r2.Header.Get("Idempotent-Replayed"))
	}
	if v := e.verify(s); !v.Valid {
		t.Fatalf("chain invalid after projection: %+v", v)
	}
}

func mustHash(t *testing.T, s string) mmr.Hash {
	t.Helper()
	b, err := hex.DecodeString(s)
	var h mmr.Hash
	if err != nil || len(b) != len(h) {
		t.Fatalf("bad hash %q", s)
	}
	copy(h[:], b)
	return h
}

func mustHashes(t *testing.T, ss []string) []mmr.Hash {
	out := make([]mmr.Hash, len(ss))
	for i, s := range ss {
		out[i] = mustHash(t, s)
	}
	return out
}

func (e *env) get(path string, out any) int {
	e.t.Helper()
	return e.bearer("GET", path, nil, out)
}

// TestV2ProofsVerifyClientSide plays the auditor: everything the server says
// is checked with the standalone verifiers, using only the responses.
func TestV2ProofsVerifyClientSide(t *testing.T) {
	e := newEnv(t)
	s := uniq("demo-it-mmr-p")
	e.ingest(s, 10, s+"-a")
	var head0 V2Head
	if code := e.get("/v2/tree/head", &head0); code != 200 || head0.Size == 0 {
		t.Fatalf("head: %d %+v", code, head0)
	}
	for seq := 1; seq <= 10; seq++ {
		var lf V2Leaf
		if code := e.get(fmt.Sprintf("/v2/leaf?stream_id=%s&seq_no=%d", s, seq), &lf); code != 200 {
			t.Fatalf("leaf %d: status %d", seq, code)
		}
		if !lf.EventPresent || !lf.Matches {
			t.Fatalf("leaf %d: present=%v matches=%v", seq, lf.EventPresent, lf.Matches)
		}
		if got := mmr.LeafHash(lf.LeafIndex, lf.Canonical); got != mustHash(t, lf.LeafHash) {
			t.Fatalf("leaf %d: LeafHash(index, canonical) = %v, server says %s", seq, got, lf.LeafHash)
		}
		var inc V2Inclusion
		if code := e.get(fmt.Sprintf("/v2/proof/inclusion?seq=%d&tree_size=%d", lf.LeafIndex, head0.Size), &inc); code != 200 {
			t.Fatalf("inclusion %d: status %d", seq, code)
		}
		if inc.Root != head0.Root {
			t.Fatalf("inclusion root %s, head root %s", inc.Root, head0.Root)
		}
		if err := mmr.VerifyInclusion(lf.LeafIndex, head0.Size, mustHash(t, lf.LeafHash), mustHashes(t, inc.Path), mustHash(t, head0.Root)); err != nil {
			t.Fatalf("inclusion %d does not verify: %v", seq, err)
		}
	}
	e.ingest(s, 5, s+"-b")
	var head1 V2Head
	e.get("/v2/tree/head", &head1)
	for _, path := range []string{
		fmt.Sprintf("/v2/proof/consistency?first=%d&second=%d", head0.Size, head1.Size),
		fmt.Sprintf("/v2/proof/consistency?first=%d", head0.Size), // second defaults to the current size
	} {
		var c V2Consistency
		if code := e.get(path, &c); code != 200 {
			t.Fatalf("%s: status %d", path, code)
		}
		if c.FirstRoot != head0.Root || c.SecondRoot != head1.Root {
			t.Fatalf("%s: roots %s/%s, heads %s/%s", path, c.FirstRoot, c.SecondRoot, head0.Root, head1.Root)
		}
		if err := mmr.VerifyConsistency(head0.Size, head1.Size, mustHash(t, head0.Root), mustHash(t, head1.Root), mustHashes(t, c.Path)); err != nil {
			t.Fatalf("%s does not verify: %v", path, err)
		}
	}
}

func TestV2LeafDetectsTamper(t *testing.T) {
	e := newEnv(t)
	s := uniq("demo-it-mmr-t")
	e.ingest(s, 5, s+"-a")
	if code := e.bearer("POST", "/v1/lab/tamper", map[string]any{"stream_id": s, "seq_no": 3, "mode": "db_actor"}, nil); code != 200 {
		t.Fatalf("tamper: status %d", code)
	}
	var lf V2Leaf
	e.get(fmt.Sprintf("/v2/leaf?stream_id=%s&seq_no=3", s), &lf)
	if !lf.EventPresent || lf.Matches {
		t.Fatalf("tampered event: present=%v matches=%v, want present and NOT matching", lf.EventPresent, lf.Matches)
	}
	var head V2Head
	e.get("/v2/tree/head", &head)
	var inc V2Inclusion
	e.get(fmt.Sprintf("/v2/proof/inclusion?seq=%d", lf.LeafIndex), &inc)
	if err := mmr.VerifyInclusion(lf.LeafIndex, inc.TreeSize, mustHash(t, lf.LeafHash), mustHashes(t, inc.Path), mustHash(t, inc.Root)); err != nil {
		t.Fatalf("the tree's leaf itself must still verify: %v", err)
	}
	var untouched V2Leaf
	e.get(fmt.Sprintf("/v2/leaf?stream_id=%s&seq_no=2", s), &untouched)
	if !untouched.Matches {
		t.Fatal("an untouched event reports a mismatch")
	}
}

func TestV2BadParams(t *testing.T) {
	e := newEnv(t)
	s := uniq("demo-it-mmr-b")
	e.ingest(s, 3, s+"-a")
	var head V2Head
	e.get("/v2/tree/head", &head)
	for _, c := range []struct {
		path string
		want int
	}{
		{fmt.Sprintf("/v2/proof/inclusion?seq=%d", head.Size), 400},
		{"/v2/proof/inclusion?seq=abc", 400},
		{"/v2/proof/inclusion", 400},
		{fmt.Sprintf("/v2/proof/inclusion?seq=0&tree_size=%d", head.Size+1), 400},
		{"/v2/proof/consistency?first=0", 400},
		{fmt.Sprintf("/v2/proof/consistency?first=%d&second=%d", head.Size, head.Size-1), 400},
		{"/v2/proof/consistency?first=-1", 400},
		{"/v2/leaf?seq_no=1", 400},
		{"/v2/leaf?stream_id=" + s + "&seq_no=x", 400},
		{"/v2/leaf?stream_id=" + s + "&seq_no=999", 404},
	} {
		var body map[string]any
		if code := e.get(c.path, &body); code != c.want {
			t.Fatalf("%s: status %d (%v), want %d", c.path, code, body, c.want)
		}
	}
}

func TestV2NeedsAuditScope(t *testing.T) {
	e := newEnv(t)
	resp, err := http.Get(e.ts.URL + "/v2/tree/head")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("no credentials: status %d, want 401", resp.StatusCode)
	}
}
