package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"logsentinel/internal/client"
	"logsentinel/internal/sim"
	"logsentinel/internal/store"
	"sigauth"
)

// Step is one request/response in a lab scenario.
type Step struct {
	Label   string  `json:"label"`
	Request string  `json:"request"`
	Expect  string  `json:"expect"`
	Status  int     `json:"status"`
	Code    string  `json:"code,omitempty"`
	OK      bool    `json:"ok"`
	Detail  string  `json:"detail,omitempty"`
	Ms      float64 `json:"ms"`
}

// ScenarioResult is returned by POST /v1/lab/scenario.
type ScenarioResult struct {
	Name       string         `json:"name"`
	Title      string         `json:"title"`
	Defends    string         `json:"defends"`
	StreamID   string         `json:"stream_id"`
	Passed     bool           `json:"passed"`
	Steps      []Step         `json:"steps"`
	Summary    map[string]any `json:"summary,omitempty"`
	DurationMs float64        `json:"duration_ms"`
}

type scenarioFn func(l *labRun, ctx context.Context) error

type scenarioDef struct {
	title, defends string
	fn             scenarioFn
}

var scenarios = map[string]scenarioDef{
	"attack_simulation":    {"Seed attack simulation", "Generates 4 demo streams with a brute-force, privilege escalation, session hijack and password spray hidden in normal traffic", (*labRun).attackSimulation},
	"duplicate_retry":      {"Duplicate retry", "Client retries are idempotent: same Idempotency-Key replays the stored response, re-sent event_ids are never stored twice", (*labRun).duplicateRetry},
	"idempotency_conflict": {"Idempotency-Key reuse with a different body", "A key cannot be reused to smuggle a different payload", (*labRun).idemConflict},
	"replay_attack":        {"Captured request replay", "Byte-identical replays are rejected by the nonce cache even inside the skew window", (*labRun).replay},
	"stale_timestamp":      {"Stale / future timestamp", "Signed requests older or newer than the skew window are rejected", (*labRun).stale},
	"invalid_signature":    {"Forged signature", "Requests signed with the wrong secret are rejected", (*labRun).invalidSig},
	"body_tamper":          {"Body altered in transit", "Changing one byte of a signed body invalidates the HMAC", (*labRun).bodyTamper},
	"scope_violation":      {"Credential scope violation", "Ingest keys cannot read/audit; read keys cannot write; bearer tokens cannot write", (*labRun).scopeViolation},
	"concurrent_burst":     {"Concurrent burst", "200 signed requests from 32 goroutines (with duplicate retries mixed in) keep the chain gap-free and valid", (*labRun).burst},
}

type labRun struct {
	s       *Server
	agent   *client.Client
	stream  string
	fresh   bool
	res     *ScenarioResult
	counter atomic.Int64
}

func (l *labRun) key(tag string) string {
	return fmt.Sprintf("lab-%s-%d-%d", tag, time.Now().UnixNano(), l.counter.Add(1))
}

func (l *labRun) step(label, request, expect string, wantStatus int, wantCode string, r *client.Response, err error, detail string) *Step {
	st := Step{Label: label, Request: request, Expect: expect}
	if err != nil {
		st.Detail = err.Error()
	} else {
		st.Status, st.Ms = r.Status, msf(r.Duration)
		var e APIError
		if json.Unmarshal(r.Body, &e) == nil {
			st.Code = e.Error.Code
		}
		st.OK = r.Status == wantStatus && (wantCode == "" || st.Code == wantCode)
		st.Detail = detail
		if st.Detail == "" && st.Code != "" {
			st.Detail = e.Error.Message
		}
	}
	l.res.Steps = append(l.res.Steps, st)
	return &l.res.Steps[len(l.res.Steps)-1]
}

func (s *Server) labClient(keyID string) (*client.Client, error) {
	k, ok := s.Auth.Keys.Lookup(keyID)
	if !ok {
		return nil, fmt.Errorf("lab key %q not configured", keyID)
	}
	return client.New(s.Cfg.SelfURL, k.ID, k.Secret), nil
}

func (s *Server) scenario(w http.ResponseWriter, r *http.Request, _ *sigauth.Result, body []byte) {
	var req struct {
		Name     string `json:"name"`
		StreamID string `json:"stream_id"`
		Fresh    bool   `json:"fresh"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, 400, "invalid_json", err.Error())
		return
	}
	def, ok := scenarios[req.Name]
	if !ok {
		names := make([]string, 0, len(scenarios))
		for n := range scenarios {
			names = append(names, n)
		}
		sort.Strings(names)
		writeErr(w, 400, "unknown_scenario", "scenario must be one of: "+strings.Join(names, ", "))
		return
	}
	if req.StreamID == "" {
		req.StreamID = "demo-lab"
	}
	if !store.IsDemo(req.StreamID) {
		writeErr(w, 403, "demo_streams_only", "lab scenarios only write to streams prefixed with demo-")
		return
	}
	agent, err := s.labClient(s.Cfg.LabIngestKey)
	if err != nil {
		writeErr(w, 500, "lab_misconfigured", err.Error())
		return
	}
	run := &labRun{s: s, agent: agent, stream: req.StreamID, fresh: req.Fresh,
		res: &ScenarioResult{Name: req.Name, Title: def.title, Defends: def.defends, StreamID: req.StreamID, Steps: []Step{}}}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	t0 := time.Now()
	if err := def.fn(run, ctx); err != nil {
		run.res.Steps = append(run.res.Steps, Step{Label: "scenario error", Detail: err.Error()})
	}
	run.res.Passed = len(run.res.Steps) > 0
	for _, st := range run.res.Steps {
		run.res.Passed = run.res.Passed && st.OK
	}
	run.res.DurationMs = msf(time.Since(t0))
	writeJSON(w, 200, run.res)
}

func batchBody(stream string, evs []sim.Event) []byte {
	b, _ := json.Marshal(sim.Batch{StreamID: stream, Events: evs})
	return b
}

func (l *labRun) sample(n int, tag string) []sim.Event {
	return sim.Simple(time.Now(), fmt.Sprintf("%s-%d", tag, time.Now().UnixNano()), 0, n)
}

// ---------------------------------------------------------------------------

func (l *labRun) attackSimulation(ctx context.Context) error {
	if l.fresh {
		for _, s := range []string{"demo-auth", "demo-iam", "demo-data", "demo-ops"} {
			if err := l.s.Store.Reset(ctx, s); err != nil {
				return err
			}
		}
	}
	run := fmt.Sprintf("sim%d", time.Now().Unix())
	batches := sim.Story(time.Now(), "demo-", run, time.Now().UnixNano(), 100)
	total := 0
	perStream := map[string]int{}
	for i, b := range batches {
		body := batchBody(b.StreamID, b.Events)
		resp, err := l.agent.Ingest(ctx, fmt.Sprintf("%s-batch-%03d", run, i), body)
		var ir IngestResponse
		if err == nil {
			_ = json.Unmarshal(resp.Body, &ir)
		}
		total += ir.Accepted
		perStream[b.StreamID] += ir.Accepted
		l.step(fmt.Sprintf("%s batch %d", b.StreamID, i+1), fmt.Sprintf("POST /v1/logs/ingest (%d events, HMAC-signed as %s)", len(b.Events), l.agent.KeyID),
			"201 Created", 201, "", resp, err, fmt.Sprintf("seq %d..%d appended", ir.FirstSeq, ir.LastSeq))
	}
	l.res.Summary = map[string]any{"events": total, "per_stream": perStream, "streams": []string{"demo-auth", "demo-iam", "demo-data", "demo-ops"}}
	return nil
}

func (l *labRun) duplicateRetry(ctx context.Context) error {
	k := l.key("dup")
	evs := l.sample(3, "dup")
	body := batchBody(l.stream, evs)
	r1, err := l.agent.Ingest(ctx, k, body)
	var first IngestResponse
	if err == nil {
		_ = json.Unmarshal(r1.Body, &first)
	}
	l.step("original request", "POST /v1/logs/ingest Idempotency-Key="+k, "201, 3 events appended", 201, "", r1, err,
		fmt.Sprintf("accepted %d, seq %d..%d", first.Accepted, first.FirstSeq, first.LastSeq))

	// Network timeout -> client retries: same key, same body, NEW nonce/signature.
	r2, err := l.agent.Ingest(ctx, k, body)
	var second IngestResponse
	if err == nil {
		_ = json.Unmarshal(r2.Body, &second)
	}
	st := l.step("client retry (same key, fresh signature)", "POST /v1/logs/ingest Idempotency-Key="+k, "201 replayed from idempotency store, nothing re-appended", 201, "", r2, err,
		fmt.Sprintf("Idempotent-Replayed=%s, seq %d..%d (identical)", headerOr(r2, "Idempotent-Replayed"), second.FirstSeq, second.LastSeq))
	st.OK = st.OK && headerOr(r2, "Idempotent-Replayed") == "true" && second.FirstSeq == first.FirstSeq && second.LastSeq == first.LastSeq

	// Same events re-sent under a different key: per-event dedup by event_id.
	k2 := l.key("dup2")
	r3, err := l.agent.Ingest(ctx, k2, body)
	var third IngestResponse
	if err == nil {
		_ = json.Unmarshal(r3.Body, &third)
	}
	st = l.step("same events, new Idempotency-Key", "POST /v1/logs/ingest Idempotency-Key="+k2, "200, all 3 reported as duplicates", 200, "", r3, err,
		fmt.Sprintf("accepted %d, duplicates %d", third.Accepted, len(third.Duplicates)))
	st.OK = st.OK && third.Accepted == 0 && len(third.Duplicates) == 3
	return nil
}

func (l *labRun) idemConflict(ctx context.Context) error {
	k := l.key("conflict")
	r1, err := l.agent.Ingest(ctx, k, batchBody(l.stream, l.sample(1, "c1")))
	l.step("first use of key", "POST /v1/logs/ingest Idempotency-Key="+k, "201", 201, "", r1, err, "")
	r2, err := l.agent.Ingest(ctx, k, batchBody(l.stream, l.sample(1, "c2")))
	l.step("same key, different body", "POST /v1/logs/ingest Idempotency-Key="+k, "422 idempotency_conflict", 422, "idempotency_conflict", r2, err, "")
	return nil
}

func (l *labRun) replay(ctx context.Context) error {
	body := batchBody(l.stream, l.sample(1, "replay"))
	req, err := l.agent.Prepare(ctx, http.MethodPost, "/v1/logs/ingest", l.key("replay"), body)
	if err != nil {
		return err
	}
	r1, err := l.agent.Send(req, body)
	l.step("legitimate request", "POST /v1/logs/ingest nonce="+req.Header.Get(sigauth.HeaderNonce)[:8]+"…", "201", 201, "", r1, err, "")
	r2, err := l.agent.Send(req, body) // attacker re-sends the captured bytes
	l.step("attacker replays captured request (identical headers + body)", "POST /v1/logs/ingest nonce="+req.Header.Get(sigauth.HeaderNonce)[:8]+"…", "401 replayed_nonce", 401, sigauth.CodeReplayedNonce, r2, err, "")
	return nil
}

func (l *labRun) stale(ctx context.Context) error {
	old := *l.agent
	old.Now = func() time.Time { return time.Now().Add(-10 * time.Minute) }
	r1, err := old.Ingest(ctx, l.key("stale"), batchBody(l.stream, l.sample(1, "stale")))
	l.step("request signed 10 minutes ago", "POST /v1/logs/ingest X-LS-Timestamp=now-600s", "401 stale_timestamp", 401, sigauth.CodeStaleTimestamp, r1, err, "")
	fut := *l.agent
	fut.Now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	r2, err := fut.Ingest(ctx, l.key("future"), batchBody(l.stream, l.sample(1, "future")))
	l.step("request dated 10 minutes in the future", "POST /v1/logs/ingest X-LS-Timestamp=now+600s", "401 stale_timestamp", 401, sigauth.CodeStaleTimestamp, r2, err, "")
	return nil
}

func (l *labRun) invalidSig(ctx context.Context) error {
	forged := *l.agent
	forged.Secret = "attacker-guessed-secret-123"
	r, err := forged.Ingest(ctx, l.key("forged"), batchBody(l.stream, l.sample(1, "forged")))
	l.step("signed with a guessed secret", "POST /v1/logs/ingest X-LS-Key-Id="+forged.KeyID, "401 bad_signature", 401, sigauth.CodeBadSignature, r, err, "")
	return nil
}

func (l *labRun) bodyTamper(ctx context.Context) error {
	evs := l.sample(1, "mitm")
	evs[0].Severity = "critical"
	evs[0].Action = "data.export"
	orig := batchBody(l.stream, evs)
	req, err := l.agent.Prepare(ctx, http.MethodPost, "/v1/logs/ingest", l.key("mitm"), orig)
	if err != nil {
		return err
	}
	evs[0].Severity = "info" // man-in-the-middle downgrades severity to hide the export
	r, err := l.agent.Send(req, batchBody(l.stream, evs))
	l.step("severity changed critical→info after signing", "POST /v1/logs/ingest (body modified in transit)", "401 bad_signature", 401, sigauth.CodeBadSignature, r, err, "")
	return nil
}

func (l *labRun) scopeViolation(ctx context.Context) error {
	ro, err := l.s.labClient(l.s.Cfg.LabReadOnlyKey)
	if err != nil {
		return err
	}
	r1, err := ro.Ingest(ctx, l.key("scope"), batchBody(l.stream, l.sample(1, "scope")))
	l.step("read/audit credential tries to write", "POST /v1/logs/ingest signed by "+ro.KeyID, "403 insufficient_scope", 403, sigauth.CodeInsufficientScope, r1, err, "")
	r2, err := l.agent.Do(ctx, http.MethodGet, "/v1/forensics/verify?stream_id="+l.stream, "", nil)
	l.step("ingest credential tries to audit the chain", "GET /v1/forensics/verify signed by "+l.agent.KeyID, "403 insufficient_scope", 403, sigauth.CodeInsufficientScope, r2, err, "")
	r3, err := l.agent.Do(ctx, http.MethodGet, "/v1/events?limit=5", "", nil)
	l.step("ingest credential tries to read events", "GET /v1/events signed by "+l.agent.KeyID, "403 insufficient_scope", 403, sigauth.CodeInsufficientScope, r3, err, "")

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, l.s.Cfg.SelfURL+"/v1/logs/ingest", nil)
	req.Header.Set("Authorization", "Bearer "+ro.Secret)
	req.Header.Set(sigauth.HeaderIdempotency, l.key("bearer"))
	r4, err := l.agent.Send(req, batchBody(l.stream, l.sample(1, "bearer")))
	l.step("bearer token used for a write", "POST /v1/logs/ingest Authorization: Bearer …", "401 signature_required", 401, sigauth.CodeSignatureRequired, r4, err, "")
	return nil
}

func (l *labRun) burst(ctx context.Context) error {
	const requests, perReq, workers = 200, 5, 32
	run := fmt.Sprintf("burst-%d", time.Now().UnixNano())
	type job struct {
		i     int
		key   string
		body  []byte
		retry bool
	}
	jobs := make(chan job)
	var (
		mu       sync.Mutex
		lat      []float64
		statuses = map[int]int{}
		accepted atomic.Int64
		replayed atomic.Int64
		failures atomic.Int64
		firstErr error
	)
	t0 := time.Now()
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				r, err := l.agent.Ingest(ctx, j.key, j.body)
				mu.Lock()
				if err != nil {
					failures.Add(1)
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					continue
				}
				statuses[r.Status]++
				lat = append(lat, msf(r.Duration))
				mu.Unlock()
				if r.Header.Get("Idempotent-Replayed") == "true" {
					replayed.Add(1)
				} else if r.Status == 201 {
					var ir IngestResponse
					_ = json.Unmarshal(r.Body, &ir)
					accepted.Add(int64(ir.Accepted))
				}
			}
		}()
	}
	var sent []job
	for i := 0; i < requests; i++ {
		var j job
		if i%10 == 9 && len(sent) > 0 { // every 10th request is a retry of an earlier one
			j = sent[(i*7)%len(sent)]
			j.retry = true
		} else {
			j = job{i: i, key: fmt.Sprintf("%s-%04d", run, i), body: batchBody(l.stream, sim.Simple(time.Now(), run, i*perReq, perReq))}
			sent = append(sent, j)
		}
		jobs <- j
	}
	close(jobs)
	wg.Wait()
	elapsed := time.Since(t0)
	sort.Float64s(lat)
	unique := len(sent)

	st := Step{Label: fmt.Sprintf("%d concurrent requests (%d unique batches + %d retries) from %d goroutines", requests, unique, requests-unique, workers),
		Request: "POST /v1/logs/ingest × " + fmt.Sprint(requests), Expect: fmt.Sprintf("%d events appended exactly once", unique*perReq)}
	st.OK = firstErr == nil && accepted.Load() == int64(unique*perReq)
	st.Status = 201
	st.Ms = msf(elapsed)
	st.Detail = fmt.Sprintf("accepted %d events, %d idempotent replays, statuses %v", accepted.Load(), replayed.Load(), statuses)
	if firstErr != nil {
		st.Detail += "; first error: " + firstErr.Error()
	}
	l.res.Steps = append(l.res.Steps, st)

	rep, err := l.s.Store.Verify(ctx, l.stream, 0)
	vs := Step{Label: "verify chain after the burst", Request: "GET /v1/forensics/verify?stream_id=" + l.stream, Expect: "valid, no gaps, both stores agree"}
	if err != nil {
		vs.Detail = err.Error()
	} else {
		vs.OK, vs.Status, vs.Ms = rep.Valid, 200, rep.DurationMs
		vs.Detail = fmt.Sprintf("valid=%v, %d/%d records verified in Postgres and segments", rep.Valid, rep.VerifiedCount, rep.HeadSeq)
		if !rep.Valid && rep.FirstBroken != nil {
			vs.Detail += " — " + rep.FirstBroken.Reason + " (this stream was tampered earlier; reset it to re-run cleanly)"
		}
	}
	l.res.Steps = append(l.res.Steps, vs)
	l.res.Summary = map[string]any{
		"requests": requests, "workers": workers, "events_accepted": accepted.Load(), "idempotent_replays": replayed.Load(),
		"elapsed_ms": msf(elapsed), "events_per_sec": float64(accepted.Load()) / elapsed.Seconds(),
		"p50_ms": pct(lat, .5), "p95_ms": pct(lat, .95), "p99_ms": pct(lat, .99), "network_failures": failures.Load(),
	}
	return nil
}

func headerOr(r *client.Response, h string) string {
	if r == nil {
		return ""
	}
	if v := r.Header.Get(h); v != "" {
		return v
	}
	return "false"
}

// ---------------------------------------------------------------------------

func (s *Server) tamper(w http.ResponseWriter, r *http.Request, _ *sigauth.Result, body []byte) {
	var req struct {
		StreamID string `json:"stream_id"`
		Seq      int64  `json:"seq_no"`
		Mode     string `json:"mode"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, 400, "invalid_json", err.Error())
		return
	}
	if !store.IsDemo(req.StreamID) {
		writeErr(w, 403, "demo_streams_only", "tampering is only allowed on streams prefixed with demo-")
		return
	}
	if req.Seq <= 0 {
		var head int64
		if err := s.Store.Pool.QueryRow(r.Context(), `SELECT seq_no FROM streams WHERE stream_id=$1`, req.StreamID).Scan(&head); err != nil || head == 0 {
			writeErr(w, 404, "stream_not_found", "stream has no records")
			return
		}
		req.Seq = max(1, head/2)
	}
	tr, err := s.Store.Tamper(r.Context(), req.StreamID, req.Seq, req.Mode)
	if errors.Is(err, store.ErrStreamNotFound) {
		writeErr(w, 404, "record_not_found", "no such record")
		return
	}
	if err != nil {
		writeErr(w, 400, "tamper_failed", err.Error())
		return
	}
	rep, err := s.Store.Verify(r.Context(), req.StreamID, 48)
	if err != nil {
		writeErr(w, 500, "verify_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"tamper": tr, "verify": rep})
}

func (s *Server) reset(w http.ResponseWriter, r *http.Request, _ *sigauth.Result, body []byte) {
	var req struct {
		StreamID string `json:"stream_id"`
		AllDemo  bool   `json:"all_demo"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, 400, "invalid_json", err.Error())
		return
	}
	targets := []string{req.StreamID}
	if req.AllDemo {
		ids, err := s.Store.StreamIDs(r.Context())
		if err != nil {
			writeErr(w, 500, "db_error", err.Error())
			return
		}
		targets = targets[:0]
		for _, id := range ids {
			if store.IsDemo(id) {
				targets = append(targets, id)
			}
		}
	}
	for _, id := range targets {
		if !store.IsDemo(id) {
			writeErr(w, 403, "demo_streams_only", "only demo- streams can be reset")
			return
		}
		if err := s.Store.Reset(r.Context(), id); err != nil {
			writeErr(w, 500, "reset_failed", err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"reset": targets})
}
