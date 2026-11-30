package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"runtime"
	"sync"
	"time"

	"logsentinel/internal/canon"
	"logsentinel/internal/store"
	"sigauth"
)

const (
	maxBody         = 1 << 20
	maxEvents       = 500
	maxPayloadBytes = 16 << 10
	maxFuture       = 5 * time.Minute
	maxPast         = 30 * 24 * time.Hour
)

// Field grammars. None allow '|', which keeps the pipe-joined hash input
// unambiguous (no two different events can produce the same pre-image).
var (
	reStream = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	reID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
	reActor  = regexp.MustCompile(`^[A-Za-z0-9._:@/+=-]{1,128}$`)
	reAction = regexp.MustCompile(`^[a-z][a-z0-9_.:-]{0,63}$`)
	reIdem   = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)
)

var severities = map[string]bool{"debug": true, "info": true, "low": true, "medium": true, "high": true, "critical": true}

type ingestRequest struct {
	StreamID string       `json:"stream_id"`
	Events   []eventInput `json:"events"`
}

type eventInput struct {
	EventID    string          `json:"event_id"`
	OccurredAt string          `json:"occurred_at"`
	Actor      string          `json:"actor"`
	Action     string          `json:"action"`
	Severity   string          `json:"severity"`
	Payload    json.RawMessage `json:"payload"`
}

type fieldError struct {
	Index   int    `json:"index"`
	EventID string `json:"event_id,omitempty"`
	Field   string `json:"field"`
	Message string `json:"message"`
}

// IngestResponse is the body of a successful ingest (also what is replayed
// for a repeated Idempotency-Key).
type IngestResponse struct {
	StreamID   string            `json:"stream_id"`
	Accepted   int               `json:"accepted"`
	Duplicates []string          `json:"duplicates"`
	FirstSeq   int64             `json:"first_seq,omitempty"`
	LastSeq    int64             `json:"last_seq,omitempty"`
	HeadSeq    int64             `json:"head_seq"`
	HeadHash   string            `json:"head_hash"`
	Events     []store.Committed `json:"events"`
	Segment    any               `json:"segment,omitempty"`
	Timing     map[string]any    `json:"timing"`
	ReceivedAt string            `json:"received_at"`
	AuthKeyID  string            `json:"auth_key_id"`
	ServedBy   string            `json:"served_by,omitempty"` // the API node that took the request
}

// ingest implements POST /v1/logs/ingest.
func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	body, err := readBody(w, r, maxBody)
	if err != nil {
		return
	}

	// 1. Authenticity: HMAC signature, skew window, nonce replay, scope.
	res, err := s.Auth.Authenticate(r, body, true)
	if err == nil {
		err = sigauth.Require(res, sigauth.ScopeIngest)
	}
	if err != nil {
		s.authFail(w, r, res, err)
		return
	}
	req, ok := decodeIngest(w, body)
	if !ok {
		return
	}
	s.ingestBatch(w, r, started, body, req, res, provenance{keyID: res.Key.ID, maxPast: maxPast})
}

// provenance is what the server records about who sent an event.
type provenance struct {
	keyID   string
	extra   map[string]any // added to payload._ls (v2: auth method and key epoch)
	maxPast time.Duration  // how far occurred_at may lie in the past
}

func decodeIngest(w http.ResponseWriter, body []byte) (*ingestRequest, bool) {
	var req ingestRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return nil, false
	}
	return &req, true
}

// ingestBatch validates and stores an authenticated batch (v1 and v2).
func (s *Server) ingestBatch(w http.ResponseWriter, r *http.Request, started time.Time, body []byte, req *ingestRequest, res *sigauth.Result, prov provenance) {
	// 2. Idempotency-Key is mandatory for writes.
	idem := r.Header.Get(sigauth.HeaderIdempotency)
	if !reIdem.MatchString(idem) {
		writeErr(w, http.StatusBadRequest, "idempotency_key_required", "Idempotency-Key header is required (8-128 chars of [A-Za-z0-9._:-])")
		return
	}

	// 3. Shape.
	if !reStream.MatchString(req.StreamID) {
		writeErr(w, http.StatusBadRequest, "invalid_stream_id", "stream_id must match "+reStream.String())
		return
	}
	if len(req.Events) == 0 || len(req.Events) > maxEvents {
		writeErr(w, http.StatusBadRequest, "invalid_batch", fmt.Sprintf("events must contain 1-%d items", maxEvents))
		return
	}

	// 4. Concurrent validation + enrichment (goroutines + sync.WaitGroup).
	t0 := time.Now()
	evs, ferrs, workers := s.prepare(req.Events, prov)
	validateDur := time.Since(t0)
	if len(ferrs) > 0 {
		writeErrDetails(w, http.StatusBadRequest, "invalid_events", fmt.Sprintf("%d event(s) failed validation; nothing was stored", len(ferrs)), ferrs)
		return
	}

	// 5. Atomic, idempotent append to both stores.
	sum := sha256.Sum256(body)
	reqHash := hex.EncodeToString(sum[:])
	scopedKey := res.Key.ID + ":" + idem // keys are namespaced per credential
	meta := respMeta{AuthKeyID: res.Key.ID, ReceivedAt: canon.Time(started), ValidateMs: msf(validateDur), Workers: workers, Node: s.Cfg.NodeName}
	var status int
	var respBody []byte
	var replayed bool
	var err error
	if s.Cfg.LogNodeURL != "" { // stateless API node: the log node sequences and stores
		status, respBody, replayed, err = s.forwardCommit(r.Context(), commitRequest{Stream: req.StreamID, IdemKey: scopedKey, ReqHash: reqHash, Events: evs, Meta: meta})
	} else {
		status, respBody, replayed, err = s.Store.Ingest(r.Context(), req.StreamID, scopedKey, reqHash, evs,
			func(o *store.IngestOutcome) (int, []byte) { return buildIngestResponse(o, meta) })
	}
	var counts struct {
		Accepted   int      `json:"accepted"`
		Duplicates []string `json:"duplicates"`
	}
	_ = json.Unmarshal(respBody, &counts)
	accepted, dups := counts.Accepted, len(counts.Duplicates)
	switch {
	case errors.Is(err, store.ErrIdempotencyConflict):
		s.Metrics.Reject(Rejection{At: time.Now().UTC(), Code: "idempotency_conflict", Status: 422, KeyID: res.Key.ID, RemoteIP: remoteIP(r), Path: r.URL.Path, Message: err.Error()})
		writeErr(w, http.StatusUnprocessableEntity, "idempotency_conflict", err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "ingest_failed", err.Error())
		return
	}
	s.Metrics.Batches.Add(1)
	s.Metrics.EventsAccepted.Add(int64(accepted))
	s.Metrics.EventsDuplicate.Add(int64(dups))
	s.Metrics.ObserveIngest(time.Since(started))
	w.Header().Set("Content-Type", "application/json")
	if replayed {
		s.Metrics.Replays.Add(1)
		w.Header().Set("Idempotent-Replayed", "true")
	}
	w.WriteHeader(status)
	_, _ = w.Write(respBody)
}

func msf(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// prepare validates, canonicalises and enriches every event using a pool of
// goroutines. Order is preserved because each worker writes to its own index.
func (s *Server) prepare(in []eventInput, prov provenance) ([]store.NewEvent, []fieldError, int) {
	out := make([]store.NewEvent, len(in))
	errs := make([]*fieldError, len(in))
	workers := min(runtime.NumCPU(), len(in), 16)
	jobs := make(chan int)
	now := time.Now()
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				ev, fe := validateEventFrom(in[i], prov, now)
				if fe != nil {
					fe.Index, fe.EventID = i, in[i].EventID
					errs[i] = fe
					continue
				}
				out[i] = ev
			}
		}()
	}
	for i := range in {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	var fes []fieldError
	for _, e := range errs {
		if e != nil {
			fes = append(fes, *e)
		}
	}
	return out, fes, workers
}

func validateEvent(e eventInput, keyID string, now time.Time) (store.NewEvent, *fieldError) {
	return validateEventFrom(e, provenance{keyID: keyID, maxPast: maxPast}, now)
}

func validateEventFrom(e eventInput, prov provenance, now time.Time) (store.NewEvent, *fieldError) {
	bad := func(field, msg string) (store.NewEvent, *fieldError) {
		return store.NewEvent{}, &fieldError{Field: field, Message: msg}
	}
	if !reID.MatchString(e.EventID) {
		return bad("event_id", "must match "+reID.String())
	}
	if !reActor.MatchString(e.Actor) {
		return bad("actor", "must match "+reActor.String())
	}
	if !reAction.MatchString(e.Action) {
		return bad("action", "must match "+reAction.String())
	}
	if !severities[e.Severity] {
		return bad("severity", "must be one of debug|info|low|medium|high|critical")
	}
	t, err := time.Parse(time.RFC3339Nano, e.OccurredAt)
	if err != nil {
		return bad("occurred_at", "must be RFC 3339 (e.g. 2026-11-28T08:46:00Z)")
	}
	if t.After(now.Add(maxFuture)) || t.Before(now.Add(-prov.maxPast)) {
		if prov.maxPast == maxPast {
			return bad("occurred_at", "must be within the last 30 days and not more than 5 minutes in the future")
		}
		return bad("occurred_at", "must be within the last "+prov.maxPast.String()+" and not more than 5 minutes in the future")
	}
	if len(e.Payload) == 0 {
		e.Payload = json.RawMessage(`{}`)
	}
	if len(e.Payload) > maxPayloadBytes {
		return bad("payload", "payload exceeds 16 KiB")
	}
	// Enrichment: decode, attach server-side provenance, re-canonicalise.
	var p map[string]any
	d := json.NewDecoder(bytes.NewReader(e.Payload))
	d.UseNumber()
	if err := d.Decode(&p); err != nil || p == nil {
		return bad("payload", "must be a JSON object")
	}
	if _, err := canon.JSON(e.Payload); err != nil { // rejects duplicate keys, deep nesting, bad numbers
		return bad("payload", err.Error())
	}
	if _, reserved := p["_ls"]; reserved {
		return bad("payload", "key _ls is reserved for server enrichment")
	}
	enrich := map[string]any{"ingest_key": prov.keyID}
	for k, v := range prov.extra {
		enrich[k] = v
	}
	if ip, ok := p["source_ip"].(string); ok {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return bad("payload.source_ip", "not a valid IP address")
		}
		enrich["ip_scope"] = ipScope(parsed)
	}
	p["_ls"] = enrich
	raw, _ := json.Marshal(p)
	c, err := canon.JSON(raw)
	if err != nil {
		return bad("payload", err.Error())
	}
	return store.NewEvent{EventID: e.EventID, OccurredAt: canon.Time(t), Occurred: t.UTC().Truncate(time.Microsecond),
		Actor: e.Actor, Action: e.Action, Severity: e.Severity, Payload: c}, nil
}

func ipScope(ip net.IP) string {
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsPrivate():
		return "private"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	}
	return "public"
}
