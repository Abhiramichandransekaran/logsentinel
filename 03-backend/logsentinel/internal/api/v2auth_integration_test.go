package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"logsentinel/internal/client"
	"logsentinel/internal/replay"
	"logsentinel/internal/sim"
	"sigauth"
)

// v2 Module II, milestone 1: forward-secure Ed25519 agents, end to end through
// the HTTP API and the PostgreSQL epoch registry.

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type v2rig struct {
	e     *env
	clock *clock
	id    string
	seed  []byte
	agent *sigauth.Agent
	c     *client.Client
	next  int
}

// newV2 enrols a fresh agent (unique id per test) on e's server, with a clock
// the test controls on both sides.
func newV2(t *testing.T, e *env) *v2rig {
	t.Helper()
	id := fmt.Sprintf("it-agent-%d", time.Now().UnixNano())
	sum := sha256.Sum256([]byte(id))
	seed := sum[:]
	r := &v2rig{e: e, clock: &clock{t: time.Now()}, id: id, seed: seed}
	r.useVerifier(e.srv)
	a, err := sigauth.NewAgent(id, seed)
	if err != nil {
		t.Fatal(err)
	}
	a.Now = r.clock.now
	r.agent = a
	r.c = client.New(e.ts.URL, "", "")
	r.c.Agent = a
	t.Cleanup(func() {
		_, _ = e.st.Pool.Exec(context.Background(), `DELETE FROM agent_epochs WHERE agent_id = $1`, id)
	})
	return r
}

func (r *v2rig) useVerifier(srv *Server) {
	v, err := sigauth.NewEdVerifier(context.Background(),
		[]sigauth.AgentKey{{ID: r.id, Pub: sigauth.PublicKeyForSeed(r.seed), Scopes: []sigauth.Scope{sigauth.ScopeIngest}}},
		r.e.st.AgentEpochs(), sigauth.NewMemReplay(120*time.Second, 10000), r.clock.now)
	if err != nil {
		r.e.t.Fatal(err)
	}
	srv.Ed = v
}

func (r *v2rig) batch(stream string, n int) []byte {
	b, _ := json.Marshal(sim.Batch{StreamID: stream, Events: sim.Simple(time.Now(), r.id, r.next, n)})
	r.next += n
	return b
}

func (r *v2rig) send(stream string, n int) *client.Response {
	r.e.t.Helper()
	resp, err := r.c.Ingest(context.Background(), fmt.Sprintf("v2-%d", time.Now().UnixNano()), r.batch(stream, n))
	if err != nil {
		r.e.t.Fatal(err)
	}
	return resp
}

func errorCode(resp *client.Response) string {
	var b struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(resp.Body, &b)
	return b.Error.Code
}

func TestV2IngestWithRotatingAgent(t *testing.T) {
	e := newEnv(t)
	r := newV2(t, e)
	stream := fmt.Sprintf("demo-it-v2-%d", time.Now().UnixNano())
	for i := range 3 {
		resp := r.send(stream, 5)
		if resp.Status != http.StatusCreated {
			t.Fatalf("batch %d: %d %s", i, resp.Status, resp.Body)
		}
		if got := resp.Header.Get(sigauth.HeaderKnownEpoch); got != strconv.Itoa(i) {
			t.Fatalf("batch %d: X-LS-Known-Epoch = %q, want %d", i, got, i)
		}
		r.clock.add(61 * time.Second) // next batch rotates
	}
	var epochs int
	_ = e.st.Pool.QueryRow(context.Background(), `SELECT count(*) FROM agent_epochs WHERE agent_id = $1`, r.id).Scan(&epochs)
	if epochs != 3 {
		t.Fatalf("%d epochs stored, want 3", epochs)
	}
	// Every event records the key epoch that signed it.
	if err := e.st.Barrier(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows, err := e.st.Pool.Query(context.Background(), `SELECT payload->'_ls'->>'auth', (payload->'_ls'->>'epoch')::int FROM events WHERE stream_id = $1 ORDER BY seq_no`, stream)
	if err != nil {
		t.Fatal(err)
	}
	var i int
	for rows.Next() {
		var auth string
		var epoch int
		_ = rows.Scan(&auth, &epoch)
		if auth != "ed25519" || epoch != i/5 {
			t.Fatalf("event %d: auth %q epoch %d, want ed25519 epoch %d", i, auth, epoch, i/5)
		}
		i++
	}
	if i != 15 {
		t.Fatalf("%d events stored, want 15", i)
	}
}

func TestV2StolenKeyCannotSignClosedEpoch(t *testing.T) {
	e := newEnv(t)
	r := newV2(t, e)
	stream := fmt.Sprintf("demo-it-v2-%d", time.Now().UnixNano())
	for range 3 {
		if resp := r.send(stream, 1); resp.Status != http.StatusCreated {
			t.Fatalf("%d %s", resp.Status, resp.Body)
		}
		r.clock.add(61 * time.Second)
	}
	// Agent is at epoch 2, epoch 1 closed over 60 s ago. The thief has epoch 2's key
	// and claims epoch 1 (or 0) to pass events off as older.
	for _, claim := range []string{"1", "0"} {
		body := r.batch(stream, 1)
		req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/v2/logs/ingest", bytes.NewReader(body))
		req.Header.Set(sigauth.HeaderIdempotency, fmt.Sprintf("theft-%s-%d", claim, time.Now().UnixNano()))
		_ = r.agent.Sign(req, body, 1)
		req.Header.Set(sigauth.HeaderEpoch, claim)
		resp, err := r.c.Send(req, body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != http.StatusUnauthorized || errorCode(resp) != sigauth.CodeClosedEpoch {
			t.Fatalf("claim epoch %s: %d %s, want 401 %s", claim, resp.Status, resp.Body, sigauth.CodeClosedEpoch)
		}
	}
}

func TestV2ClockWindowCheckedBeforeSignature(t *testing.T) {
	e := newEnv(t)
	r := newV2(t, e)
	body := r.batch("demo-it-v2-clock", 1)
	req, _ := r.c.Prepare(context.Background(), http.MethodPost, "/v2/logs/ingest", "clock-0001", body)
	req.Header.Set(sigauth.HeaderSignature, "AAAA") // junk: would fail verification
	r.clock.add(45 * time.Second)                   // the spec's skewed client (+-45 s)
	before := e.srv.Ed.SignatureChecks()
	resp, _ := r.c.Send(req, body)
	if errorCode(resp) != sigauth.CodeStaleTimestamp {
		t.Fatalf("got %d %s, want %s", resp.Status, resp.Body, sigauth.CodeStaleTimestamp)
	}
	if n := e.srv.Ed.SignatureChecks() - before; n != 0 {
		t.Fatalf("%d signature verifications for a request outside the clock window, want 0", n)
	}
}

func TestV2ReplayRejected(t *testing.T) {
	e := newEnv(t)
	r := newV2(t, e)
	stream := fmt.Sprintf("demo-it-v2-%d", time.Now().UnixNano())
	body := r.batch(stream, 2)
	req, _ := r.c.Prepare(context.Background(), http.MethodPost, "/v2/logs/ingest", "replay-0001", body)
	first, _ := r.c.Send(req, body)
	again, _ := r.c.Send(req, body)
	if first.Status != http.StatusCreated || errorCode(again) != sigauth.CodeReplayedNonce {
		t.Fatalf("first %d, replay %d %s", first.Status, again.Status, again.Body)
	}
}

func TestV2BackdatingBounded(t *testing.T) {
	e := newEnv(t)
	r := newV2(t, e)
	b, _ := json.Marshal(sim.Batch{StreamID: "demo-it-v2-old", Events: sim.Simple(time.Now().Add(-20*time.Minute), r.id, 0, 1)})
	resp, _ := r.c.Ingest(context.Background(), "old-00001", b)
	if resp.Status != http.StatusBadRequest || errorCode(resp) != "invalid_events" {
		t.Fatalf("event dated 20 min ago: %d %s, want 400 invalid_events", resp.Status, resp.Body)
	}
}

// Two API nodes share nothing but PostgreSQL: an epoch announced to one is
// known to the other.
func TestV2EpochsSharedAcrossNodes(t *testing.T) {
	e := newEnv(t)
	r := newV2(t, e)
	stream := fmt.Sprintf("demo-it-v2-%d", time.Now().UnixNano())
	nodeB := New(e.st, e.srv.Auth, e.srv.Cfg)
	r.useVerifier(nodeB)
	tsB := httptest.NewServer(nodeB.Handler())
	defer tsB.Close()

	if resp := r.send(stream, 1); resp.Status != http.StatusCreated { // node A, epoch 0
		t.Fatalf("%d %s", resp.Status, resp.Body)
	}
	r.clock.add(61 * time.Second)
	if resp := r.send(stream, 1); resp.Status != http.StatusCreated { // node A stores epoch 1
		t.Fatalf("%d %s", resp.Status, resp.Body)
	}
	if len(r.agent.Pending()) != 0 {
		t.Fatal("node A did not acknowledge the announcement")
	}
	r.c.BaseURL = tsB.URL // epoch-1 request, no announcement attached, to node B
	if resp := r.send(stream, 1); resp.Status != http.StatusCreated {
		t.Fatalf("node B: %d %s", resp.Status, resp.Body)
	}
}

func TestV2AgentsEndpoint(t *testing.T) {
	e := newEnv(t)
	r := newV2(t, e)
	_ = r.send(fmt.Sprintf("demo-it-v2-%d", time.Now().UnixNano()), 1)
	var out struct {
		Epochs []struct {
			AgentID   string `json:"agent_id"`
			PublicKey string `json:"public_key"`
		} `json:"epochs"`
	}
	if st := e.get("/v2/agents", &out); st != http.StatusOK {
		t.Fatalf("status %d", st)
	}
	for _, ep := range out.Epochs {
		if ep.AgentID == r.id && len(ep.PublicKey) == 64 {
			return
		}
	}
	t.Fatalf("agent %s not listed", r.id)
}

// Milestone 2: the replay gate lives in Valkey, so a request captured from
// node A and replayed to node B is refused, though B never saw it.
func TestV2ReplayAcrossNodesBlockedByValkey(t *testing.T) {
	addr := os.Getenv("LS_TEST_VALKEY_ADDR")
	if addr == "" {
		t.Skip("LS_TEST_VALKEY_ADDR not set")
	}
	e := newEnv(t)
	r := newV2(t, e)
	gate, err := replay.NewGate(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	gate.Prefix = fmt.Sprintf("rgit:%d", time.Now().UnixNano())
	nodeB := New(e.st, e.srv.Auth, e.srv.Cfg)
	for _, srv := range []*Server{e.srv, nodeB} {
		r.useVerifier(srv)
		srv.Ed.Replay = gate // both nodes share only Valkey and PostgreSQL
	}
	tsB := httptest.NewServer(nodeB.Handler())
	defer tsB.Close()

	stream := fmt.Sprintf("demo-it-v2-%d", time.Now().UnixNano())
	body := r.batch(stream, 2)
	req, _ := r.c.Prepare(context.Background(), http.MethodPost, "/v2/logs/ingest", "xnode-0001", body)
	first, _ := r.c.Send(req, body) // node A
	if first.Status != http.StatusCreated {
		t.Fatalf("node A: %d %s", first.Status, first.Body)
	}
	replayed := req.Clone(context.Background())
	replayed.URL, _ = url.Parse(tsB.URL + "/v2/logs/ingest")
	replayed.Host = ""
	again, _ := r.c.Send(replayed, body) // the same bytes, to node B
	if again.Status != http.StatusUnauthorized || errorCode(again) != sigauth.CodeReplayedNonce {
		t.Fatalf("node B accepted a replay: %d %s", again.Status, again.Body)
	}
}
