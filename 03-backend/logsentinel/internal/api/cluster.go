package api

// v2 Module II, milestone 3: stateless API nodes.
//
// An API node (LS_ROLE=api) authenticates (clock window, Ed25519 or HMAC,
// Valkey replay gate), validates and canonicalises a batch, then forwards it
// to the log node, the single writer of the MMR log, over an internal endpoint
// authenticated with a shared key. The log node sequences the batch, makes it
// durable and answers; the API node relays the answer. API nodes hold no state
// of their own: any number can run behind a load balancer.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"logsentinel/internal/checkpoint"
	"logsentinel/internal/store"
)

const (
	headerInternalTS  = "X-LS-Internal-Ts"
	headerInternalSig = "X-LS-Internal-Sig"
)

// respMeta is what the response needs from the node that took the request.
type respMeta struct {
	AuthKeyID  string  `json:"auth_key_id"`
	ReceivedAt string  `json:"received_at"`
	ValidateMs float64 `json:"validate_ms"`
	Workers    int     `json:"workers"`
	Node       string  `json:"node,omitempty"`
}

func buildIngestResponse(o *store.IngestOutcome, m respMeta) (int, []byte) {
	resp := IngestResponse{
		StreamID: o.StreamID, Accepted: len(o.Committed), Duplicates: o.Duplicates,
		HeadSeq: o.HeadSeq, HeadHash: o.HeadHash, Events: o.Committed,
		ReceivedAt: m.ReceivedAt, AuthKeyID: m.AuthKeyID, ServedBy: m.Node,
		Timing: map[string]any{"validate_ms": m.ValidateMs, "validate_workers": m.Workers, "tx_ms": msf(o.TxDuration)},
	}
	if len(o.Committed) > 0 {
		resp.FirstSeq, resp.LastSeq = o.Committed[0].Seq, o.Committed[len(o.Committed)-1].Seq
	}
	if len(resp.Events) > 100 {
		resp.Events = resp.Events[:100]
	}
	if o.Segment != nil {
		resp.Segment = o.Segment
	}
	b, _ := json.Marshal(resp)
	if len(o.Committed) == 0 {
		return http.StatusOK, b // everything was a duplicate
	}
	return http.StatusCreated, b
}

type commitRequest struct {
	Stream  string           `json:"stream"`
	IdemKey string           `json:"idem_key"`
	ReqHash string           `json:"req_hash"`
	Events  []store.NewEvent `json:"events"`
	Meta    respMeta         `json:"meta"`
}

type commitResponse struct {
	Status   int             `json:"status"`
	Body     json.RawMessage `json:"body,omitempty"`
	Replayed bool            `json:"replayed"`
	Code     string          `json:"code,omitempty"`
	Error    string          `json:"error,omitempty"`
}

func internalSig(key, ts string, body []byte) string { return checkpoint.Sign(key, ts, body) }

var forwardClient = &http.Client{Timeout: 30 * time.Second}

// forwardCommit sends a validated batch to the log node.
func (s *Server) forwardCommit(ctx context.Context, cr commitRequest) (int, []byte, bool, error) {
	body, _ := json.Marshal(cr)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Cfg.LogNodeURL+"/internal/v2/commit", bytes.NewReader(body))
	if err != nil {
		return 0, nil, false, err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set(headerInternalTS, ts)
	req.Header.Set(headerInternalSig, internalSig(s.Cfg.InternalKey, ts, body))
	resp, err := forwardClient.Do(req)
	if err != nil {
		return 0, nil, false, fmt.Errorf("log node unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	var out commitResponse
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil {
		return 0, nil, false, fmt.Errorf("log node: HTTP %d %s", resp.StatusCode, raw)
	}
	switch out.Code {
	case "":
		return out.Status, out.Body, out.Replayed, nil
	case "idempotency_conflict":
		return 0, nil, false, store.ErrIdempotencyConflict
	default:
		return 0, nil, false, errors.New(out.Error)
	}
}

// internalCommit is POST /internal/v2/commit on the log node.
func (s *Server) internalCommit(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.InternalKey == "" {
		writeErr(w, http.StatusNotFound, "not_found", "no internal key configured")
		return
	}
	body, err := readBody(w, r, 4<<20)
	if err != nil {
		return
	}
	ts := r.Header.Get(headerInternalTS)
	unix, _ := strconv.ParseInt(ts, 10, 64)
	if d := time.Since(time.Unix(unix, 0)); d > 30*time.Second || d < -30*time.Second ||
		!hmac.Equal([]byte(internalSig(s.Cfg.InternalKey, ts, body)), []byte(r.Header.Get(headerInternalSig))) {
		writeErr(w, http.StatusUnauthorized, "internal_auth", "bad internal signature")
		return
	}
	var cr commitRequest
	if err := json.Unmarshal(body, &cr); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	st, b, replayed, err := s.Store.Ingest(r.Context(), cr.Stream, cr.IdemKey, cr.ReqHash, cr.Events,
		func(o *store.IngestOutcome) (int, []byte) { return buildIngestResponse(o, cr.Meta) })
	out := commitResponse{Status: st, Body: b, Replayed: replayed}
	switch {
	case errors.Is(err, store.ErrIdempotencyConflict):
		out = commitResponse{Code: "idempotency_conflict", Error: err.Error()}
	case err != nil:
		out = commitResponse{Code: "ingest_failed", Error: err.Error()}
	}
	writeJSON(w, http.StatusOK, out)
}
