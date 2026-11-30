package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"segstore"
)

// EventRow is an event as returned by the read APIs.
type EventRow struct {
	StreamID   string          `json:"stream_id"`
	Seq        int64           `json:"seq_no"`
	EventID    string          `json:"event_id"`
	OccurredAt time.Time       `json:"occurred_at"`
	IngestedAt time.Time       `json:"ingested_at"`
	Actor      string          `json:"actor"`
	Action     string          `json:"action"`
	Severity   string          `json:"severity"`
	Payload    json.RawMessage `json:"payload"`
	Canonical  string          `json:"payload_canonical"`
	PrevHash   string          `json:"prev_hash"`
	EntryHash  string          `json:"entry_hash"`
}

const rowCols = `stream_id, seq_no, event_id, occurred_at, ingested_at, actor, action, severity, payload::text, coalesce(payload_canonical, ''), prev_hash, entry_hash`

func scanRows(rows pgx.Rows) ([]EventRow, error) {
	defer rows.Close()
	out := []EventRow{}
	for rows.Next() {
		var e EventRow
		var p string
		if err := rows.Scan(&e.StreamID, &e.Seq, &e.EventID, &e.OccurredAt, &e.IngestedAt, &e.Actor, &e.Action, &e.Severity, &p, &e.Canonical, &e.PrevHash, &e.EntryHash); err != nil {
			return nil, err
		}
		e.Payload = json.RawMessage(p)
		e.OccurredAt, e.IngestedAt = e.OccurredAt.UTC(), e.IngestedAt.UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// Recent returns the newest events by ingestion order (optionally one stream).
func (s *Store) Recent(ctx context.Context, stream string, limit int) ([]EventRow, error) {
	if stream != "" {
		rows, err := s.Pool.Query(ctx, `SELECT `+rowCols+` FROM events WHERE stream_id = $1 ORDER BY seq_no DESC LIMIT $2`, stream, limit)
		if err != nil {
			return nil, err
		}
		return scanRows(rows)
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+rowCols+` FROM events ORDER BY ingested_at DESC, stream_id, seq_no DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return scanRows(rows)
}

// StreamIDs lists all streams.
func (s *Store) StreamIDs(ctx context.Context) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT stream_id FROM streams ORDER BY stream_id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ByStream loads each stream's events in [from, to] ordered by occurred_at.
// Streams are queried concurrently (one goroutine each, joined with a
// WaitGroup); the caller merges the k sorted lists with a heap.
func (s *Store) ByStream(ctx context.Context, streams []string, from, to time.Time, perStream int) ([][]EventRow, error) {
	out := make([][]EventRow, len(streams))
	errs := make([]error, len(streams))
	var wg sync.WaitGroup
	for i, id := range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rows, err := s.Pool.Query(ctx, `SELECT `+rowCols+` FROM events WHERE stream_id = $1 AND occurred_at BETWEEN $2 AND $3 ORDER BY occurred_at, seq_no LIMIT $4`, id, from, to, perStream)
			if err != nil {
				errs[i] = err
				return
			}
			out[i], errs[i] = scanRows(rows)
		}()
	}
	wg.Wait()
	return out, errors.Join(errs...)
}

// StreamInfo summarises one stream.
type StreamInfo struct {
	StreamID   string                 `json:"stream_id"`
	HeadSeq    int64                  `json:"head_seq"`
	HeadHash   string                 `json:"head_hash"`
	CreatedAt  time.Time              `json:"created_at"`
	UpdatedAt  time.Time              `json:"updated_at"`
	SegmentSeq uint64                 `json:"segment_head_seq"`
	Segments   []segstore.SegmentInfo `json:"segments"`
}

// Streams lists streams with their chain heads and segment layout.
func (s *Store) Streams(ctx context.Context) ([]StreamInfo, error) {
	rows, err := s.Pool.Query(ctx, `SELECT stream_id, seq_no, latest_hash, created_at, updated_at FROM streams ORDER BY stream_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StreamInfo{}
	for rows.Next() {
		var si StreamInfo
		if err := rows.Scan(&si.StreamID, &si.HeadSeq, &si.HeadHash, &si.CreatedAt, &si.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, si)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if l, err := s.Log(out[i].StreamID); err == nil {
			out[i].Segments = l.Segments()
			out[i].SegmentSeq = l.LastSeq()
		}
	}
	return out, nil
}

// Totals are headline counts.
type Totals struct {
	Streams         int64 `json:"streams"`
	Events          int64 `json:"events"`
	IdempotencyKeys int64 `json:"idempotency_keys"`
}

func (s *Store) Totals(ctx context.Context) (Totals, error) {
	var t Totals
	err := s.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM streams), (SELECT coalesce(sum(seq_no),0) FROM streams), (SELECT count(*) FROM idempotency_keys)`).Scan(&t.Streams, &t.Events, &t.IdempotencyKeys)
	return t, err
}

// ---------------------------------------------------------------------------
// Forensics Lab operations. The API layer only allows these on "demo-" streams.

// TamperResult describes what the simulated attacker changed.
type TamperResult struct {
	Mode   string `json:"mode"`
	Seq    int64  `json:"seq_no"`
	Before string `json:"before"`
	After  string `json:"after"`
	Where  string `json:"where"`
}

// Tamper simulates an attacker with direct storage access.
func (s *Store) Tamper(ctx context.Context, stream string, seq int64, mode string) (*TamperResult, error) {
	unlock := s.lock(stream)
	defer unlock()
	if err := s.Barrier(ctx); err != nil { // the row must be materialized before it can be edited
		return nil, err
	}
	switch mode {
	case "db_actor":
		var before string
		if err := s.Pool.QueryRow(ctx, `SELECT actor FROM events WHERE stream_id=$1 AND seq_no=$2`, stream, seq).Scan(&before); err != nil {
			return nil, notFound(err)
		}
		if _, err := s.Pool.Exec(ctx, `UPDATE events SET actor = 'mallory' WHERE stream_id=$1 AND seq_no=$2`, stream, seq); err != nil {
			return nil, err
		}
		return &TamperResult{Mode: mode, Seq: seq, Before: before, After: "mallory", Where: "postgres: events.actor"}, nil
	case "db_payload":
		var before string
		if err := s.Pool.QueryRow(ctx, `SELECT payload::text FROM events WHERE stream_id=$1 AND seq_no=$2`, stream, seq).Scan(&before); err != nil {
			return nil, notFound(err)
		}
		var after string
		if err := s.Pool.QueryRow(ctx, `UPDATE events SET payload = payload || '{"outcome":"success","note":"nothing to see here"}'::jsonb
			WHERE stream_id=$1 AND seq_no=$2 RETURNING payload::text`, stream, seq).Scan(&after); err != nil {
			return nil, err
		}
		return &TamperResult{Mode: mode, Seq: seq, Before: before, After: after, Where: "postgres: events.payload (JSONB)"}, nil
	case "db_delete":
		var id string
		if err := s.Pool.QueryRow(ctx, `DELETE FROM events WHERE stream_id=$1 AND seq_no=$2 RETURNING event_id`, stream, seq).Scan(&id); err != nil {
			return nil, notFound(err)
		}
		return &TamperResult{Mode: mode, Seq: seq, Before: id, After: "(row deleted)", Where: "postgres: events"}, nil
	case "segment":
		log, err := s.Log(stream)
		if err != nil {
			return nil, err
		}
		var before, after string
		pos, err := log.UnsafeRewrite(uint64(seq), func(b []byte) []byte {
			l, err := decodeLink(b)
			if err != nil || l.Actor == "" {
				return b
			}
			before = l.Actor
			r := []rune(l.Actor)
			if unicode.IsUpper(r[0]) {
				r[0] = unicode.ToLower(r[0])
			} else {
				r[0] = unicode.ToUpper(r[0])
			}
			l.Actor = string(r)
			after = l.Actor
			nb := encodeLink(l)
			if len(nb) != len(b) {
				return b
			}
			return nb
		})
		if err != nil {
			return nil, notFound(err)
		}
		return &TamperResult{Mode: mode, Seq: seq, Before: before, After: after,
			Where: fmt.Sprintf("segment %s @ byte %d (CRC recomputed by attacker)", pos.Segment, pos.Offset)}, nil
	}
	return nil, fmt.Errorf("unknown tamper mode %q", mode)
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, segstore.ErrNotFound) {
		return ErrStreamNotFound
	}
	return err
}

// Reset deletes a stream from both stores.
func (s *Store) Reset(ctx context.Context, stream string) error {
	unlock := s.lock(stream)
	defer unlock()
	// Everything this stream acknowledged must be in PostgreSQL first, or the
	// projector would re-create rows after the delete. The projector never
	// takes stream locks, so waiting here cannot deadlock.
	if err := s.Barrier(ctx); err != nil {
		return err
	}
	defer s.forgetStream(stream)
	if _, err := s.Pool.Exec(ctx, `DELETE FROM events WHERE stream_id=$1`, stream); err != nil {
		return err
	}
	if _, err := s.Pool.Exec(ctx, `DELETE FROM streams WHERE stream_id=$1`, stream); err != nil {
		return err
	}
	s.segMu.Lock()
	if l, ok := s.segs[stream]; ok {
		l.Close()
		delete(s.segs, stream)
	}
	s.segMu.Unlock()
	return segstore.RemoveAll(s.segDir(stream))
}

// IsDemo reports whether a stream may be tampered with / reset.
func IsDemo(stream string) bool { return strings.HasPrefix(stream, "demo-") }
