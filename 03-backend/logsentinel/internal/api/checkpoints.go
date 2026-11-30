package api

// v2 Module II, milestone 4 on the log node: checkpoint proposals, quorum
// collection, the anchor list, and divergence bisection.

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"logsentinel/internal/checkpoint"
	"logsentinel/internal/store"
	"mmr"
	"sigauth"
)

type cpState struct {
	mu       sync.Mutex
	sigs     map[uint64]map[string]checkpoint.Sig
	refusals map[uint64]map[string]string
}

// verifyInternal checks the node-to-node signature (API nodes, verifiers).
func (s *Server) verifyInternal(w http.ResponseWriter, r *http.Request, body []byte) bool {
	ts := r.Header.Get(headerInternalTS)
	unix, _ := strconv.ParseInt(ts, 10, 64)
	if s.Cfg.InternalKey == "" {
		writeErr(w, http.StatusNotFound, "not_found", "no internal key configured")
		return false
	}
	if d := time.Since(time.Unix(unix, 0)); d > 30*time.Second || d < -30*time.Second ||
		!hmac.Equal([]byte(internalSig(s.Cfg.InternalKey, ts, body)), []byte(r.Header.Get(headerInternalSig))) {
		writeErr(w, http.StatusUnauthorized, "internal_auth", "bad internal signature")
		return false
	}
	return true
}

// proposal is the next checkpoint to sign, or nil while the log (and its
// PostgreSQL projection) has not reached it.
func (s *Server) proposal(ctx context.Context) (*checkpoint.Proposal, error) {
	t := s.Store.MMR()
	ps := s.Store.ProjectionStatus()
	if t == nil || ps == nil {
		return nil, nil
	}
	last, err := s.Store.LastAnchorSize(ctx)
	if err != nil {
		return nil, err
	}
	next := last + checkpoint.Interval
	if t.Leaves() < next || ps.LeafWatermark < next {
		return nil, nil
	}
	root, err := mmr.Root(t, next)
	if err != nil {
		return nil, err
	}
	x, err := s.Store.LogXOR(0, next)
	if err != nil {
		return nil, err
	}
	return &checkpoint.Proposal{Size: next, Root: root.String(), LogXOR: x.String()}, nil
}

func (s *Server) cpPending(w http.ResponseWriter, r *http.Request) {
	if !s.verifyInternal(w, r, nil) {
		return
	}
	p, err := s.proposal(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "checkpoint", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) cpSign(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(w, r, 64<<10)
	if err != nil || !s.verifyInternal(w, r, body) {
		return
	}
	var in struct {
		Size      uint64 `json:"size"`
		Verifier  string `json:"verifier"`
		Signature string `json:"signature"`
		Refused   string `json:"refused"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	p, err := s.proposal(r.Context())
	if err != nil || p == nil || p.Size != in.Size {
		writeJSON(w, http.StatusOK, map[string]any{"accepted": false, "reason": "not the pending proposal"})
		return
	}
	s.cp.mu.Lock()
	defer s.cp.mu.Unlock()
	if s.cp.sigs == nil {
		s.cp.sigs, s.cp.refusals = map[uint64]map[string]checkpoint.Sig{}, map[uint64]map[string]string{}
	}
	if in.Refused != "" {
		if s.cp.refusals[p.Size] == nil {
			s.cp.refusals[p.Size] = map[string]string{}
		}
		s.cp.refusals[p.Size][in.Verifier] = in.Refused
		writeJSON(w, http.StatusOK, map[string]any{"accepted": true})
		return
	}
	sig := checkpoint.Sig{Verifier: in.Verifier, Signature: in.Signature}
	// A verifier signs only when PostgreSQL's XOR equals the log's, so the
	// signature must verify over the log's XOR.
	if !s.Verifiers.Valid(sig, p.Size, p.Root, p.LogXOR) {
		writeJSON(w, http.StatusOK, map[string]any{"accepted": false, "reason": "invalid signature"})
		return
	}
	if s.cp.sigs[p.Size] == nil {
		s.cp.sigs[p.Size] = map[string]checkpoint.Sig{}
	}
	s.cp.sigs[p.Size][in.Verifier] = sig
	if got := s.cp.sigs[p.Size]; len(got) >= checkpoint.Quorum(len(s.Verifiers)) {
		a := checkpoint.Anchor{Size: p.Size, Root: p.Root, PGXOR: p.LogXOR}
		for _, sg := range got {
			a.Signatures = append(a.Signatures, sg)
		}
		if err := s.Store.InsertAnchor(r.Context(), a); err != nil {
			writeErr(w, http.StatusInternalServerError, "checkpoint", err.Error())
			return
		}
		delete(s.cp.sigs, p.Size)
		delete(s.cp.refusals, p.Size)
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": true})
}

// checkpoints implements GET /v2/checkpoints.
func (s *Server) checkpoints(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	anchors, err := s.Store.Anchors(r.Context(), intParam(r.URL.Query().Get("limit"), 20, 1, 500))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	type row struct {
		checkpoint.Anchor
		ValidSignatures int `json:"valid_signatures"`
	}
	out := make([]row, len(anchors))
	for i, a := range anchors {
		out[i] = row{a, s.Verifiers.CountValid(a)}
	}
	ids := make([]string, 0, len(s.Verifiers))
	for id := range s.Verifiers {
		ids = append(ids, id)
	}
	resp := map[string]any{"interval": checkpoint.Interval, "verifiers": ids, "quorum": checkpoint.Quorum(len(s.Verifiers)), "anchors": out}
	if p, _ := s.proposal(r.Context()); p != nil {
		s.cp.mu.Lock()
		signed := []string{}
		for id := range s.cp.sigs[p.Size] {
			signed = append(signed, id)
		}
		resp["pending"] = map[string]any{"size": p.Size, "root": p.Root, "signed_by": signed, "refusals": s.cp.refusals[p.Size]}
		s.cp.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, resp)
}

// divergence implements GET /v2/divergence: binary search for the first leaf
// where PostgreSQL's materialized entry_hash differs from the log's, comparing
// XORs of ranges (each computed inside PostgreSQL, O(1) on the log side): one
// round trip per halving, so about log2(N) round trips instead of a scan that
// moves every row.
func (s *Server) divergence(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	t := s.Store.MMR()
	ps := s.Store.ProjectionStatus()
	if t == nil || ps == nil {
		writeErr(w, http.StatusServiceUnavailable, "mmr_unavailable", "not the log node")
		return
	}
	ctx := r.Context()
	size := min(t.Leaves(), ps.LeafWatermark)
	started := time.Now()
	rounds := 0
	same := func(lo, hi uint64) (bool, error) {
		rounds++
		a, err := s.Store.LogXOR(lo, hi)
		if err != nil {
			return false, err
		}
		b, err := s.Store.PGXOR(ctx, lo, hi)
		return a == b, err
	}
	eq, err := same(0, size)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "divergence", err.Error())
		return
	}
	out := map[string]any{"leaves_checked": size, "divergent": !eq}
	if !eq {
		lo, hi := uint64(0), size
		for hi-lo > 1 {
			mid := lo + (hi-lo)/2
			ok, err := same(lo, mid)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "divergence", err.Error())
				return
			}
			if ok {
				lo = mid
			} else {
				hi = mid
			}
		}
		logEntry, _ := s.Store.LogXOR(lo, lo+1)
		pgEntry, _ := s.Store.PGXOR(ctx, lo, lo+1)
		first := map[string]any{"leaf_index": lo, "log_entry_hash": logEntry.String(), "pg_entry_hash": pgEntry.String()}
		if pgEntry == (mmr.Hash{}) {
			first["pg_entry_hash"] = "(no row: deleted from PostgreSQL)"
		}
		if ref, err := t.LeafRef(lo); err == nil {
			if stream, seq, err := store.DecodeLeafRef(ref); err == nil {
				first["stream_id"], first["seq_no"] = stream, seq
			}
		}
		if last, _ := s.Store.LastAnchorSize(ctx); lo < last {
			first["anchored"] = "this leaf is covered by a quorum-signed checkpoint: PostgreSQL changed after it was anchored"
		}
		out["first_divergent_leaf"] = first
	}
	out["round_trips"] = rounds
	out["duration_ms"] = msf(time.Since(started))
	writeJSON(w, http.StatusOK, out)
}
