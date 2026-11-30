package api

// v2 Module II: ingest signed with forward-secure Ed25519 agent keys.

import (
	"net/http"
	"strconv"
	"time"

	"logsentinel/internal/hlc"
	"sigauth"
)

// maxPastV2 bounds how far back a v2 event may be dated: the spec's longest
// out-of-order delay (15 minutes, Module III). Together with the epoch stamp in
// payload._ls this stops a stolen live key from passing off events as having
// been written during long-closed epochs.
const maxPastV2 = 15 * time.Minute

// ingestV2 implements POST /v2/logs/ingest.
func (s *Server) ingestV2(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	if s.Ed == nil {
		writeErr(w, http.StatusServiceUnavailable, "v2_auth_unavailable", "no v2 agents are configured on this server")
		return
	}
	body, err := readBody(w, r, maxBody)
	if err != nil {
		return
	}
	req, ok := decodeIngest(w, body)
	if !ok {
		return
	}
	// Clock window, epoch rules, Ed25519 signature, replay gate, epoch budget.
	res, known, err := s.Ed.Authenticate(r.Context(), r, body, len(req.Events))
	if err == nil || known > 0 {
		w.Header().Set(sigauth.HeaderKnownEpoch, strconv.FormatUint(known, 10))
	}
	if err == nil {
		err = sigauth.Require(res, sigauth.ScopeIngest)
	}
	if err != nil {
		s.authFail(w, r, res, err)
		return
	}
	// The client's timestamp is inside the 30 s window, so it is within the drift bound.
	if ms, perr := strconv.ParseInt(r.Header.Get(sigauth.HeaderTimestamp), 10, 64); perr == nil {
		if ts, uerr := s.Clock.Update(hlc.Timestamp{WallMs: ms}); uerr == nil {
			w.Header().Set("X-LS-HLC", ts.String())
		}
	}
	s.ingestBatch(w, r, started, body, req, res, provenance{
		keyID:   res.Key.ID,
		maxPast: maxPastV2,
		extra:   map[string]any{"auth": "ed25519", "epoch": res.Epoch},
	})
}

// agents implements GET /v2/agents: the epoch registry (public keys only).
func (s *Server) agents(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	rows, err := s.Store.AgentEpochList(r.Context(), intParam(r.URL.Query().Get("limit"), 10, 1, 1000))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	out := map[string]any{"epochs": rows, "rules": map[string]any{
		"rotate_after_seconds": int(sigauth.EpochMaxAge.Seconds()), "rotate_after_events": sigauth.EpochMaxEvents,
		"clock_window_seconds": 30, "previous_epoch_grace_seconds": 5, "replay_window_seconds": 120,
	}}
	if s.Ed != nil {
		out["agents"] = s.Ed.AgentIDs()
		out["signature_checks"] = s.Ed.SignatureChecks()
		if st, ok := s.Ed.Replay.(interface{ Stats() map[string]any }); ok {
			out["replay_gate"] = st.Stats()
		} else {
			out["replay_gate"] = map[string]any{"backend": "in-process", "window_seconds": 120}
		}
	}
	writeJSON(w, http.StatusOK, out)
}
