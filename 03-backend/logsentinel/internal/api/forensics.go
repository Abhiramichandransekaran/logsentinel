package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"logsentinel/internal/algo"
	"logsentinel/internal/forensics"
	"logsentinel/internal/store"
	"sigauth"
)

func (s *Server) stats(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	t, err := s.Store.Totals(r.Context())
	if err != nil {
		writeErr(w, 500, "db_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"totals": t, "metrics": s.Metrics.Snapshot(s.Auth.Nonces.Len()), "mmr": s.Store.MMRStatus(), "projection": s.Store.ProjectionStatus()})
}

func (s *Server) streams(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	ss, err := s.Store.Streams(r.Context())
	if err != nil {
		writeErr(w, 500, "db_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"streams": ss})
}

func (s *Server) events(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	q := r.URL.Query()
	limit := intParam(q.Get("limit"), 100, 1, 1000)
	rows, err := s.Store.Recent(r.Context(), q.Get("stream_id"), limit)
	if err != nil {
		writeErr(w, 500, "db_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": rows})
}

// verify implements GET /v1/forensics/verify?stream_id=...
func (s *Server) verify(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	id := r.URL.Query().Get("stream_id")
	if id == "" {
		writeErr(w, 400, "stream_id_required", "stream_id query parameter is required")
		return
	}
	rep, err := s.Store.Verify(r.Context(), id, intParam(r.URL.Query().Get("trail"), 48, 0, 400))
	if errors.Is(err, store.ErrStreamNotFound) {
		writeErr(w, 404, "stream_not_found", "no such stream")
		return
	}
	if err != nil {
		writeErr(w, 500, "verify_failed", err.Error())
		return
	}
	writeJSON(w, 200, rep)
}

type rangeQuery struct {
	streams  []string
	from, to time.Time
}

func (s *Server) parseRange(r *http.Request, defaultSpan time.Duration) (*rangeQuery, error) {
	q := r.URL.Query()
	rq := &rangeQuery{to: time.Now().UTC()}
	if v := q.Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return nil, errors.New("to must be RFC 3339")
		}
		rq.to = t
	}
	rq.from = rq.to.Add(-defaultSpan)
	if v := q.Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return nil, errors.New("from must be RFC 3339")
		}
		rq.from = t
	} else if v := q.Get("minutes"); v != "" {
		rq.from = rq.to.Add(-time.Duration(intParam(v, 60, 1, 60*24*30)) * time.Minute)
	}
	if !rq.to.After(rq.from) {
		return nil, errors.New("to must be after from")
	}
	if v := q.Get("streams"); v != "" {
		rq.streams = strings.Split(v, ",")
	} else {
		ids, err := s.Store.StreamIDs(r.Context())
		if err != nil {
			return nil, err
		}
		rq.streams = ids
	}
	if len(rq.streams) > 64 {
		return nil, errors.New("at most 64 streams per query")
	}
	return rq, nil
}

// merged loads each stream's sorted events concurrently and k-way merges them.
func (s *Server) merged(r *http.Request, rq *rangeQuery, perStream int) ([]store.EventRow, error) {
	lists, err := s.Store.ByStream(r.Context(), rq.streams, rq.from, rq.to, perStream)
	if err != nil {
		return nil, err
	}
	return algo.MergeK(lists, func(a, b store.EventRow) bool { return a.OccurredAt.Before(b.OccurredAt) }), nil // LC 23
}

// anomalies implements GET /v1/forensics/anomalies.
func (s *Server) anomalies(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	rq, err := s.parseRange(r, time.Hour)
	if err != nil {
		writeErr(w, 400, "bad_query", err.Error())
		return
	}
	q := r.URL.Query()
	p := forensics.Defaults()
	p.Window = durParam(q.Get("window"), p.Window)
	p.Bucket = durParam(q.Get("bucket"), p.Bucket)
	p.FailThreshold = intParam(q.Get("threshold"), p.FailThreshold, 1, 100000)
	p.IPWindow = durParam(q.Get("ip_window"), p.IPWindow)
	p.IPDistinct = intParam(q.Get("ip_distinct"), p.IPDistinct, 2, 100)
	if p.Bucket < time.Second || p.Window < p.Bucket {
		writeErr(w, 400, "bad_query", "bucket must be >= 1s and window >= bucket")
		return
	}
	rows, err := s.merged(r, rq, 50000)
	if err != nil {
		writeErr(w, 500, "db_error", err.Error())
		return
	}
	writeJSON(w, 200, forensics.Analyze(rows, rq.from, rq.to, p, rq.streams))
}

// timeline implements GET /v1/forensics/timeline: the merged global view.
func (s *Server) timeline(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	rq, err := s.parseRange(r, time.Hour)
	if err != nil {
		writeErr(w, 400, "bad_query", err.Error())
		return
	}
	limit := intParam(r.URL.Query().Get("limit"), 300, 1, 5000)
	t0 := time.Now()
	rows, err := s.merged(r, rq, 20000)
	if err != nil {
		writeErr(w, 500, "db_error", err.Error())
		return
	}
	total := len(rows)
	if len(rows) > limit {
		rows = rows[len(rows)-limit:] // newest `limit`, still chronological
	}
	writeJSON(w, 200, map[string]any{"streams": rq.streams, "from": rq.from, "to": rq.to, "merged_total": total,
		"events": rows, "algorithm": "k-way min-heap merge of per-stream sorted lists (LeetCode 23)", "duration_ms": msf(time.Since(t0))})
}

func intParam(v string, def, lo, hi int) int {
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return max(lo, min(hi, n))
}

func durParam(v string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return def
	}
	return d
}
