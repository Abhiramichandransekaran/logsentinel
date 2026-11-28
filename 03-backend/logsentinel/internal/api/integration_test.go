package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"logsentinel/internal/client"
	"logsentinel/internal/sim"
	"logsentinel/internal/store"
	"segstore"
	"sigauth"
)

// Integration tests run against a real PostgreSQL:
//
//	LS_TEST_DATABASE_URL=postgres://logsentinel:logsentinel@localhost:5433/logsentinel?sslmode=disable go test ./...
type env struct {
	t       *testing.T
	ts      *httptest.Server
	srv     *Server
	st      *store.Store
	agent   *client.Client
	labTok  string
	dataDir string
	dbURL   string
}

var testKeys = []sigauth.Key{
	{ID: "agent-ingest", Secret: "test-ingest-secret-0001", Scopes: []sigauth.Scope{sigauth.ScopeIngest}},
	{ID: "analyst", Secret: "test-analyst-secret-0001", Scopes: []sigauth.Scope{sigauth.ScopeRead, sigauth.ScopeAudit}, Bearer: true},
	{ID: "lab-admin", Secret: "test-labadmin-secret-001", Scopes: []sigauth.Scope{sigauth.ScopeRead, sigauth.ScopeAudit, sigauth.ScopeLab}, Bearer: true},
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dbURL := os.Getenv("LS_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("LS_TEST_DATABASE_URL not set")
	}
	e := &env{t: t, dataDir: t.TempDir(), dbURL: dbURL}
	e.open()
	t.Cleanup(func() {
		// Remove streams this test created so the dev database stays clean.
		if ids, err := e.st.StreamIDs(context.Background()); err == nil {
			for _, id := range ids {
				for _, p := range []string{"demo-it-", "demo-tamper-", "demo-race-", "demo-crash-", "demo-val"} {
					if strings.HasPrefix(id, p) {
						_ = e.st.Reset(context.Background(), id)
					}
				}
			}
		}
		e.ts.Close()
		e.st.Close()
	})
	return e
}

func (e *env) open() {
	st, err := store.Open(context.Background(), e.dbURL, e.dataDir, segstore.Options{MaxSegmentRecords: 64, IndexInterval: 8})
	if err != nil {
		e.t.Fatal(err)
	}
	kr, _ := sigauth.NewKeyring(testKeys)
	e.st = st
	e.srv = New(st, sigauth.NewVerifier(kr, 5*time.Minute), Config{LabEnabled: true, LabIngestKey: "agent-ingest", LabReadOnlyKey: "analyst"})
	e.ts = httptest.NewServer(e.srv.Handler())
	e.srv.Cfg.SelfURL = e.ts.URL
	e.agent = client.New(e.ts.URL, "agent-ingest", testKeys[0].Secret)
	e.labTok = testKeys[2].Secret
}

func (e *env) bearer(method, path string, body any, out any) int {
	e.t.Helper()
	var rd *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	} else {
		rd = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+e.labTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func uniq(prefix string) string { return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano()%1e9) }

func (e *env) ingest(stream string, n int, key string) IngestResponse {
	e.t.Helper()
	body, _ := json.Marshal(sim.Batch{StreamID: stream, Events: sim.Simple(time.Now(), key, 0, n)})
	r, err := e.agent.Ingest(context.Background(), key, body)
	if err != nil || r.Status != 201 {
		e.t.Fatalf("ingest: %v %d %s", err, r.Status, r.Body)
	}
	var ir IngestResponse
	_ = json.Unmarshal(r.Body, &ir)
	return ir
}

func (e *env) verify(stream string) store.VerifyReport {
	e.t.Helper()
	var rep store.VerifyReport
	if code := e.bearer("GET", "/v1/forensics/verify?stream_id="+stream, nil, &rep); code != 200 {
		e.t.Fatalf("verify status %d", code)
	}
	return rep
}

func TestIngestAndVerifyAcrossSegments(t *testing.T) {
	e := newEnv(t)
	s := uniq("demo-it-")
	for i := 0; i < 5; i++ {
		ir := e.ingest(s, 50, fmt.Sprintf("%s-b%d", s, i))
		if ir.Accepted != 50 || ir.FirstSeq != int64(i*50+1) {
			t.Fatalf("batch %d: %+v", i, ir)
		}
	}
	rep := e.verify(s)
	if !rep.Valid || rep.VerifiedCount != 250 || rep.HeadSeq != 250 || len(rep.SegmentFiles) != 4 {
		t.Fatalf("verify: valid=%v verified=%d head=%d segs=%d %+v", rep.Valid, rep.VerifiedCount, rep.HeadSeq, len(rep.SegmentFiles), rep.FirstBroken)
	}
}

func TestTamperModesAreDetected(t *testing.T) {
	e := newEnv(t)
	cases := []struct{ mode, kind string }{
		{"db_actor", "hash_mismatch"},
		{"db_payload", "payload_mismatch"},
		{"db_delete", "seq_gap"},
		{"segment", "hash_mismatch"},
	}
	for _, c := range cases {
		t.Run(c.mode, func(t *testing.T) {
			s := uniq("demo-tamper-")
			e.ingest(s, 120, s+"-k")
			var out struct {
				Tamper store.TamperResult `json:"tamper"`
				Verify store.VerifyReport `json:"verify"`
			}
			if code := e.bearer("POST", "/v1/lab/tamper", map[string]any{"stream_id": s, "seq_no": 77, "mode": c.mode}, &out); code != 200 {
				t.Fatalf("tamper status %d", code)
			}
			v := out.Verify
			if v.Valid || v.FirstBrokenSeq == nil || *v.FirstBrokenSeq != 77 || v.FirstBroken.Kind != c.kind || v.VerifiedCount != 76 {
				t.Fatalf("mode %s: valid=%v first=%+v verified=%d", c.mode, v.Valid, v.FirstBroken, v.VerifiedCount)
			}
		})
	}
	// Non-demo streams are protected.
	if code := e.bearer("POST", "/v1/lab/tamper", map[string]any{"stream_id": "prod-auth", "seq_no": 1, "mode": "db_actor"}, nil); code != 403 {
		t.Fatalf("non-demo tamper must be 403, got %d", code)
	}
}

func TestConcurrentSameIdempotencyKey(t *testing.T) {
	e := newEnv(t)
	s := uniq("demo-race-")
	key := s + "-shared"
	body, _ := json.Marshal(sim.Batch{StreamID: s, Events: sim.Simple(time.Now(), key, 0, 10)})
	var wg sync.WaitGroup
	var mu sync.Mutex
	fresh, replays := 0, 0
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := e.agent.Ingest(context.Background(), key, body)
			if err != nil || r.Status != 201 {
				t.Errorf("status %v %v", err, r)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if r.Header.Get("Idempotent-Replayed") == "true" {
				replays++
			} else {
				fresh++
			}
		}()
	}
	wg.Wait()
	if fresh != 1 || replays != 24 {
		t.Fatalf("want exactly 1 fresh + 24 replays, got %d + %d", fresh, replays)
	}
	if rep := e.verify(s); !rep.Valid || rep.HeadSeq != 10 {
		t.Fatalf("head=%d valid=%v", rep.HeadSeq, rep.Valid)
	}
}

func TestAllLabScenariosPass(t *testing.T) {
	e := newEnv(t)
	e.bearer("POST", "/v1/lab/reset", map[string]any{"stream_id": "demo-lab"}, nil)
	for name := range scenarios {
		t.Run(name, func(t *testing.T) {
			var res ScenarioResult
			if code := e.bearer("POST", "/v1/lab/scenario", map[string]any{"name": name, "fresh": true}, &res); code != 200 {
				t.Fatalf("status %d", code)
			}
			if !res.Passed {
				b, _ := json.MarshalIndent(res.Steps, "", "  ")
				t.Fatalf("scenario failed:\n%s", b)
			}
		})
	}
}

func TestAnomaliesFindTheAttackStory(t *testing.T) {
	e := newEnv(t)
	var res ScenarioResult
	e.bearer("POST", "/v1/lab/scenario", map[string]any{"name": "attack_simulation", "fresh": true}, &res)
	var rep struct {
		Incidents []struct {
			Rule  string `json:"rule"`
			Actor string `json:"actor"`
		} `json:"incidents"`
		Correlations []struct {
			Context struct{ Kind string } `json:"context"`
		} `json:"correlations"`
		Spikes []any `json:"spikes"`
	}
	if code := e.bearer("GET", "/v1/forensics/anomalies?streams=demo-auth,demo-iam,demo-data,demo-ops&minutes=70", nil, &rep); code != 200 {
		t.Fatalf("status %d", code)
	}
	found := map[string]bool{}
	for _, in := range rep.Incidents {
		found[in.Rule+"/"+in.Actor] = true
	}
	for _, want := range []string{"brute_force/admin", "privilege_escalation_then_data_access/admin", "ip_hopping/bob", "password_spray/"} {
		if !found[want] {
			t.Errorf("missing incident %s; got %v", want, found)
		}
	}
	kinds := map[string]bool{}
	for _, c := range rep.Correlations {
		kinds[c.Context.Kind] = true
	}
	if !kinds["deploy"] || !kinds["token"] || len(rep.Spikes) == 0 {
		t.Errorf("correlations %v spikes %d", kinds, len(rep.Spikes))
	}
}

func TestSegmentReconcileAfterCrash(t *testing.T) {
	e := newEnv(t)
	s := uniq("demo-crash-")
	e.ingest(s, 30, s+"-a")
	e.ts.Close()
	e.st.Close()

	// Crash between segment fsync and COMMIT: an orphan frame sits past the DB head.
	l, err := segstore.Open(e.dataDir+"/segments/"+s, segstore.Options{MaxSegmentRecords: 64, IndexInterval: 8})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(31, []byte(`{"orphan":true}`)); err != nil {
		t.Fatal(err)
	}
	l.Close()

	e.open() // startup reconcile must roll the orphan back
	if rep := e.verify(s); !rep.Valid || rep.HeadSeq != 30 || rep.Segments.Verified != 30 {
		t.Fatalf("after orphan: valid=%v seg=%d %+v", rep.Valid, rep.Segments.Verified, rep.FirstBroken)
	}
	e.ingest(s, 5, s+"-b")

	// Lose the segment directory entirely: it is back-filled from Postgres.
	e.ts.Close()
	e.st.Close()
	if err := segstore.RemoveAll(e.dataDir + "/segments/" + s); err != nil {
		t.Fatal(err)
	}
	e.open()
	if rep := e.verify(s); !rep.Valid || rep.Segments.Verified != 35 {
		t.Fatalf("after backfill: valid=%v seg=%d %+v", rep.Valid, rep.Segments.Verified, rep.FirstBroken)
	}
}

func TestValidationRejectsBadEvents(t *testing.T) {
	e := newEnv(t)
	bad := `{"stream_id":"demo-val","events":[{"event_id":"ok-1","occurred_at":"2026-11-28T08:00:00Z","actor":"a|b","action":"auth.login","severity":"info","payload":{}},
	{"event_id":"ok-2","occurred_at":"yesterday","actor":"bob","action":"auth.login","severity":"info","payload":{"a":1,"a":2}}]}`
	r, err := e.agent.Ingest(context.Background(), uniq("val-key-"), []byte(bad))
	if err != nil || r.Status != 400 || !strings.Contains(string(r.Body), "invalid_events") {
		t.Fatalf("want 400 invalid_events, got %d %s", r.Status, r.Body)
	}
	r, _ = e.agent.Ingest(context.Background(), "", []byte(`{}`))
	if r.Status != 400 || !strings.Contains(string(r.Body), "idempotency_key_required") {
		t.Fatalf("missing key: %d %s", r.Status, r.Body)
	}
}
