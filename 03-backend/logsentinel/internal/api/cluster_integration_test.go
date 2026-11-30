package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"logsentinel/internal/client"
	"logsentinel/internal/sim"
	"logsentinel/internal/store"
)

// Milestone 3: three stateless API nodes in front of one log node. Clients
// spread one stream's batches over all three, concurrently, and retry with the
// same Idempotency-Key through a different node: every event is stored exactly
// once, the stream's sequence numbers have no gaps or duplicates, and the hash
// chain verifies.
func TestThreeStatelessAPINodes(t *testing.T) {
	e := newEnv(t)
	const key = "test-internal-key-0001"
	e.srv.Cfg.InternalKey = key
	var nodes []*httptest.Server
	for i := range 3 {
		st, err := store.OpenPool(context.Background(), e.dbURL)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		cfg := e.srv.Cfg
		cfg.LogNodeURL, cfg.InternalKey, cfg.NodeName = e.ts.URL, key, fmt.Sprintf("api-%d", i+1)
		ts := httptest.NewServer(New(st, e.srv.Auth, cfg).Handler())
		defer ts.Close()
		nodes = append(nodes, ts)
	}
	s := uniq("demo-it-3nodes")
	const batches, per = 30, 5
	served := map[string]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for b := range batches {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := client.New(nodes[b%3].URL, "agent-ingest", testKeys[0].Secret)
			body, _ := json.Marshal(sim.Batch{StreamID: s, Events: sim.Simple(time.Now(), s, b*per, per)})
			idem := fmt.Sprintf("%s-b%02d", s, b)
			r, err := c.Ingest(context.Background(), idem, body)
			if err != nil || r.Status != http.StatusCreated {
				t.Errorf("batch %d: %v %d %s", b, err, r.Status, r.Body)
				return
			}
			var resp IngestResponse
			_ = json.Unmarshal(r.Body, &resp)
			// The client retries the same batch through the next node.
			c2 := client.New(nodes[(b+1)%3].URL, "agent-ingest", testKeys[0].Secret)
			r2, err := c2.Ingest(context.Background(), idem, body)
			if err != nil || r2.Status != http.StatusCreated || r2.Header.Get("Idempotent-Replayed") != "true" {
				t.Errorf("retry %d via another node: %v %d replayed=%q", b, err, r2.Status, r2.Header.Get("Idempotent-Replayed"))
			}
			mu.Lock()
			served[resp.ServedBy]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(served) != 3 {
		t.Fatalf("batches served by %v, want all three nodes", served)
	}
	if err := e.st.Barrier(context.Background()); err != nil {
		t.Fatal(err)
	}
	var n, maxSeq, distinct int64
	_ = e.st.Pool.QueryRow(context.Background(), `SELECT count(*), max(seq_no), count(DISTINCT event_id) FROM events WHERE stream_id = $1`, s).Scan(&n, &maxSeq, &distinct)
	if n != batches*per || maxSeq != batches*per || distinct != n {
		t.Fatalf("%d rows, max seq %d, %d distinct ids; want %d of each: exactly once, no gaps", n, maxSeq, distinct, batches*per)
	}
	if v := e.verify(s); !v.Valid {
		t.Fatalf("chain invalid: %+v", v)
	}
	t.Logf("served by %v", served)
}
