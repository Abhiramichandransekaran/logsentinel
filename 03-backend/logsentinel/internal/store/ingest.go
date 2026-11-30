package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"logsentinel/internal/chain"
	"segstore"
)

// NewEvent is a validated, canonicalised event ready to be chained.
type NewEvent struct {
	EventID    string    `json:"event_id"`
	OccurredAt string    `json:"occurred_at"` // canon.Time format
	Occurred   time.Time `json:"occurred"`
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	Severity   string    `json:"severity"`
	Payload    string    `json:"payload"` // canonical JSON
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
	Segment    *segstore.Position // v1 only; the projector writes segments now
	FirstLeaf  *uint64            // v2: MMR index of the first new event
	TxDuration time.Duration
}

// ErrIdempotencyConflict: the key was used before with a different body.
var ErrIdempotencyConflict = errors.New("idempotency key was already used with a different request body")

// Ingest appends a batch to a stream, log first (v2 Module II, milestone 3):
//
//  1. claim the Idempotency-Key (in-process lock on the key); a key already
//     used is answered from the log's pending records or PostgreSQL: the
//     stored response, or ErrIdempotencyConflict if the body differs.
//  2. lock the stream; its head comes from memory (the log node is the only
//     writer) or, the first time, from PostgreSQL.
//  3. drop events whose event_id is already stored or pending.
//  4. hash-link the batch onto the head (the v1 chain, unchanged).
//  5. append to the MMR through the lock-free appender: the committer writes
//     the batch's WAL record (full events + idempotency response) and fsyncs it,
//     then commits the leaves. Only then is the client acknowledged.
//  6. the projector materializes the record into PostgreSQL and the segment
//     files asynchronously (projector.go), exactly once.
//
// respond builds the response persisted with the idempotency key.
func (s *Store) Ingest(ctx context.Context, stream, idemKey, reqHash string, evs []NewEvent,
	respond func(*IngestOutcome) (int, []byte)) (status int, body []byte, replayed bool, err error) {

	if s.mmr == nil || s.wal == nil {
		return 0, nil, false, errors.New("this node has no log (LS_ROLE=api forwards ingest to the log node)")
	}
	if idemKey != "" {
		unlockKey := s.lock("\x00idem\x00" + idemKey)
		defer unlockKey()
		st, b, found, err := s.idempotent(ctx, idemKey, reqHash)
		if err != nil || found {
			return st, b, found, err
		}
	}
	unlock := s.lock(stream)
	defer unlock()
	started := time.Now()

	h, err := s.head(ctx, stream)
	if err != nil {
		return 0, nil, false, err
	}

	// Per-event dedup: against PostgreSQL, the not-yet-projected log, and the batch.
	ids := make([]string, len(evs))
	for i, e := range evs {
		ids[i] = e.EventID
	}
	seen := s.pendingIDs(stream, ids)
	rows, err := s.Pool.Query(ctx, `SELECT event_id FROM events WHERE stream_id = $1 AND event_id = ANY($2)`, stream, ids)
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

	out := &IngestOutcome{StreamID: stream, PrevSeq: h.seq, Duplicates: []string{}, Committed: []Committed{}}
	links := make([]*chain.Link, 0, len(evs))
	prevSeq, prevHash := h.seq, h.hash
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
		out.Committed = append(out.Committed, Committed{EventID: e.EventID, Seq: l.Seq, EntryHash: l.EntryHash})
	}
	out.HeadSeq, out.HeadHash = prevSeq, prevHash
	out.TxDuration = time.Since(started)

	if len(links) == 0 { // all duplicates: nothing to log, only the key to remember
		status, body = respond(out)
		if idemKey != "" {
			if err := s.saveIdempotency(ctx, s.Pool, idemKey, reqHash, status, body); err != nil {
				return 0, nil, false, err
			}
		}
		return status, body, false, nil
	}

	status, body = respond(out)
	rec := &walRecord{Links: links}
	if idemKey != "" {
		rec.Idem = &walIdem{Key: idemKey, Hash: reqHash, Status: status, Body: body}
	}
	events := make([][]byte, len(links))
	refs := make([][]byte, len(links))
	for i, l := range links {
		events[i] = CanonicalEvent(l)
		refs[i] = encodeLeafRef(l.StreamID, l.Seq)
	}
	// The stream lock is held until the append is durable, so the next batch
	// of this stream sees these ids as pending.
	first, err := s.mmr.app.AppendWith(events, refs, func(first uint64) []byte {
		rec.First = first
		b, _ := json.Marshal(rec)
		return b
	})
	if err != nil {
		s.mmr.failures.Add(1)
		return 0, nil, false, fmt.Errorf("log append: %w", err)
	}
	s.afterAppend(stream, rec, prevSeq, prevHash)
	out.FirstLeaf = &first
	s.proj.kick()
	return status, body, false, nil
}

// idempotent answers a reused Idempotency-Key from the pending log or PostgreSQL.
func (s *Store) idempotent(ctx context.Context, key, reqHash string) (int, []byte, bool, error) {
	if p, ok := s.pendingIdem(key); ok {
		if p.Hash != reqHash {
			return 0, nil, false, ErrIdempotencyConflict
		}
		return p.Status, p.Body, true, nil
	}
	var storedHash string
	var resp []byte
	err := s.Pool.QueryRow(ctx, `SELECT request_hash, response FROM idempotency_keys WHERE key = $1`, key).Scan(&storedHash, &resp)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, false, nil
	}
	if err != nil {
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
		return 0, nil, false, fmt.Errorf("idempotency key %q has no stored response", key)
	}
	return saved.Status, saved.Body, true, nil
}

func (s *Store) saveIdempotency(ctx context.Context, q interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, key, reqHash string, status int, body []byte) error {
	saved, _ := json.Marshal(map[string]any{"status": status, "body": json.RawMessage(body)})
	_, err := q.Exec(ctx, `INSERT INTO idempotency_keys (key, request_hash, response) VALUES ($1, $2, $3) ON CONFLICT (key) DO NOTHING`, key, reqHash, saved)
	return err
}
