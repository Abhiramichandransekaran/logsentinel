package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"logsentinel/internal/chain"
	"segstore"
)

// NewEvent is a validated, canonicalised event ready to be chained.
type NewEvent struct {
	EventID    string
	OccurredAt string // canon.Time format
	Occurred   time.Time
	Actor      string
	Action     string
	Severity   string
	Payload    string // canonical JSON
}

// Committed is one appended record.
type Committed struct {
	EventID   string `json:"event_id"`
	Seq       int64  `json:"seq_no"`
	EntryHash string `json:"entry_hash"`
}

// IngestOutcome is what a batch did.
type IngestOutcome struct {
	StreamID   string
	Committed  []Committed
	Duplicates []string
	PrevSeq    int64
	HeadSeq    int64
	HeadHash   string
	Segment    *segstore.Position
	TxDuration time.Duration
}

// ErrIdempotencyConflict: the key was used before with a different body.
var ErrIdempotencyConflict = errors.New("idempotency key was already used with a different request body")

// Ingest appends a batch to a stream atomically:
//
//  1. claim the Idempotency-Key (INSERT ... ON CONFLICT DO NOTHING). If it
//     exists, lock it (FOR UPDATE) and replay the stored response - or reject
//     with ErrIdempotencyConflict if the request hash differs.
//  2. lock the stream head (SELECT ... FOR UPDATE)
//  3. drop events whose event_id is already stored (per-event idempotency)
//  4. hash-link the batch onto the head and COPY it into events
//  5. append frames to the segment log and fsync (group commit)
//  6. advance streams.latest_hash / seq_no, store the response with the key
//  7. COMMIT - on failure the segment frames are truncated again.
//
// respond builds the response persisted with the idempotency key.
func (s *Store) Ingest(ctx context.Context, stream, idemKey, reqHash string, evs []NewEvent,
	respond func(*IngestOutcome) (int, []byte)) (status int, body []byte, replayed bool, err error) {

	unlock := s.lock(stream)
	defer unlock()
	started := time.Now()

	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, nil, false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit

	if idemKey != "" {
		tag, err := tx.Exec(ctx, `INSERT INTO idempotency_keys (key, request_hash) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`, idemKey, reqHash)
		if err != nil {
			return 0, nil, false, err
		}
		if tag.RowsAffected() == 0 {
			var storedHash string
			var resp []byte
			// Blocks until a concurrent first request with this key commits.
			if err := tx.QueryRow(ctx, `SELECT request_hash, response FROM idempotency_keys WHERE key = $1 FOR UPDATE`, idemKey).Scan(&storedHash, &resp); err != nil {
				return 0, nil, false, err
			}
			if storedHash != reqHash {
				return 0, nil, false, ErrIdempotencyConflict
			}
			var saved struct {
				Status int             `json:"status"`
				Body   json.RawMessage `json:"body"`
			}
			if err := json.Unmarshal(resp, &saved); err != nil || saved.Status == 0 {
				return 0, nil, false, fmt.Errorf("idempotency key %q has no stored response", idemKey)
			}
			return saved.Status, saved.Body, true, nil
		}
	}

	if _, err := tx.Exec(ctx, `INSERT INTO streams (stream_id, latest_hash, seq_no) VALUES ($1, $2, 0) ON CONFLICT (stream_id) DO NOTHING`, stream, chain.Genesis); err != nil {
		return 0, nil, false, err
	}
	var headHash string
	var headSeq int64
	if err := tx.QueryRow(ctx, `SELECT latest_hash, seq_no FROM streams WHERE stream_id = $1 FOR UPDATE`, stream).Scan(&headHash, &headSeq); err != nil {
		return 0, nil, false, err
	}
	if err := s.reconcile(ctx, tx, stream, headSeq); err != nil {
		return 0, nil, false, fmt.Errorf("segment reconcile: %w", err)
	}

	// Per-event dedup: against the database and within the batch itself.
	ids := make([]string, len(evs))
	for i, e := range evs {
		ids[i] = e.EventID
	}
	seen := map[string]bool{}
	rows, err := tx.Query(ctx, `SELECT event_id FROM events WHERE stream_id = $1 AND event_id = ANY($2)`, stream, ids)
	if err != nil {
		return 0, nil, false, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, nil, false, err
		}
		seen[id] = true
	}
	rows.Close()

	out := &IngestOutcome{StreamID: stream, PrevSeq: headSeq, Duplicates: []string{}, Committed: []Committed{}}
	links := make([]*chain.Link, 0, len(evs))
	copyRows := make([][]any, 0, len(evs))
	prevSeq, prevHash := headSeq, headHash
	for _, e := range evs {
		if seen[e.EventID] {
			out.Duplicates = append(out.Duplicates, e.EventID)
			continue
		}
		seen[e.EventID] = true
		l := &chain.Link{StreamID: stream, EventID: e.EventID, OccurredAt: e.OccurredAt, Actor: e.Actor, Action: e.Action, Severity: e.Severity, Payload: e.Payload}
		chain.Seal(l, prevSeq, prevHash)
		prevSeq, prevHash = l.Seq, l.EntryHash
		links = append(links, l)
		copyRows = append(copyRows, []any{stream, l.Seq, e.EventID, e.Occurred, e.Actor, e.Action, e.Severity, e.Payload, e.Payload, l.PrevHash, l.EntryHash})
		out.Committed = append(out.Committed, Committed{EventID: e.EventID, Seq: l.Seq, EntryHash: l.EntryHash})
	}

	var seg *segstore.Log
	appended := false
	committed := false
	if len(links) > 0 {
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"events"},
			[]string{"stream_id", "seq_no", "event_id", "occurred_at", "actor", "action", "severity", "payload", "payload_canonical", "prev_hash", "entry_hash"},
			pgx.CopyFromRows(copyRows)); err != nil {
			return 0, nil, false, fmt.Errorf("copy events: %w", err)
		}
		if seg, err = s.Log(stream); err != nil {
			return 0, nil, false, err
		}
		defer func() {
			if appended && !committed {
				_ = seg.TruncateFrom(uint64(headSeq + 1)) // undo frames of the failed tx
			}
		}()
		for _, l := range links {
			pos, err := seg.Append(uint64(l.Seq), encodeLink(l))
			appended = true
			if err != nil {
				return 0, nil, false, fmt.Errorf("segment append: %w", err)
			}
			out.Segment = &pos
		}
		if err := seg.Sync(); err != nil {
			return 0, nil, false, fmt.Errorf("segment fsync: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE streams SET latest_hash = $2, seq_no = $3, updated_at = now() WHERE stream_id = $1`, stream, prevHash, prevSeq); err != nil {
			return 0, nil, false, err
		}
	}
	out.HeadSeq, out.HeadHash = prevSeq, prevHash
	out.TxDuration = time.Since(started)

	status, body = respond(out)
	if idemKey != "" {
		saved, _ := json.Marshal(map[string]any{"status": status, "body": json.RawMessage(body)})
		if _, err := tx.Exec(ctx, `UPDATE idempotency_keys SET response = $2 WHERE key = $1`, idemKey, saved); err != nil {
			return 0, nil, false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, nil, false, fmt.Errorf("commit: %w", err)
	}
	committed = true
	return status, body, false, nil
}
