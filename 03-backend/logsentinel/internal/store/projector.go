package store

// The projector: PostgreSQL as a materialized view of the MMR log.
//
// It reads WAL records after projection_state.wal_seq and applies each batch
// of them in ONE PostgreSQL transaction that also advances wal_seq: the events
// rows (with their v1 chain hashes), stream heads, Idempotency-Key responses
// and mmr_leaves rows. A crash before COMMIT re-applies the same records; after
// COMMIT they are never applied again: exactly once. Segment frames (v1's
// backup copy) are written and fsynced before COMMIT and rolled back if it
// fails, as v1 did; startup reconciliation handles a crash in between.

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"logsentinel/internal/chain"
	"mmr"
	"segstore"
)

const projectBatch = 64 // WAL records per transaction

type projector struct {
	s       *Store
	kickc   chan struct{}
	stop    chan struct{}
	done    chan struct{}
	applied atomic.Uint64 // last WAL seq applied
	leaves  atomic.Uint64 // MMR leaves materialized
	mu      sync.Mutex
	changed chan struct{} // closed and replaced after every applied batch

	failures atomic.Int64
	lastErr  atomic.Pointer[string]
	halted   atomic.Bool
	stopOnce sync.Once
}

// ProjectionStatus is reported in /v1/stats.
type ProjectionStatus struct {
	WALRecords     uint64 `json:"wal_records"`
	Applied        uint64 `json:"applied"`
	Lag            uint64 `json:"lag_records"`
	LeafWatermark  uint64 `json:"leaf_watermark"`
	Failures       int64  `json:"failures"`
	LastError      string `json:"last_error,omitempty"`
	RecoveredOnLog uint64 `json:"recovered_from_wal"`
}

func (s *Store) startProjector(ctx context.Context) error {
	p := &projector{s: s, kickc: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}), changed: make(chan struct{})}
	var walSeq, leaves int64
	if err := s.Pool.QueryRow(ctx, `SELECT wal_seq, leaf_watermark FROM projection_state WHERE id = 1`).Scan(&walSeq, &leaves); err != nil {
		return err
	}
	p.applied.Store(uint64(walSeq))
	p.leaves.Store(uint64(leaves))
	s.proj = p
	if err := p.drain(ctx); err != nil { // catch up before serving
		return err
	}
	go p.run()
	return nil
}

func (p *projector) kick() {
	if p == nil {
		return
	}
	select {
	case p.kickc <- struct{}{}:
	default:
	}
}

func (p *projector) run() {
	defer close(p.done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if err := p.drain(context.Background()); err != nil {
			p.failures.Add(1)
			msg := err.Error()
			p.lastErr.Store(&msg)
			slog.Error("projector", "err", err)
		}
		select {
		case <-p.stop:
			_ = p.drain(context.Background()) // finish what is durable
			return
		case <-p.kickc:
		case <-tick.C:
		}
	}
}

func (p *projector) close() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() { close(p.stop) })
	<-p.done
}

func (p *projector) drain(ctx context.Context) error {
	for {
		n, err := p.once(ctx)
		if err != nil || n == 0 {
			return err
		}
	}
}

var errBatchFull = errors.New("batch full")

func (p *projector) once(ctx context.Context) (int, error) {
	s := p.s
	from := p.applied.Load() + 1
	if from > s.wal.LastSeq() {
		return 0, nil
	}
	var recs []*walRecord
	var last uint64
	err := s.wal.Scan(from, func(seq uint64, data []byte) error {
		if len(recs) == projectBatch {
			return errBatchFull
		}
		rec := &walRecord{}
		if err := json.Unmarshal(data, rec); err != nil {
			return err
		}
		recs, last = append(recs, rec), seq
		return nil
	})
	if err != nil && !errors.Is(err, errBatchFull) {
		return 0, err
	}
	if len(recs) == 0 {
		return 0, nil
	}
	leaves, err := s.apply(ctx, recs, last)
	if err != nil {
		return 0, err
	}
	p.applied.Store(last)
	p.leaves.Store(leaves)
	s.projected(recs)
	if f := s.OnProjected; f != nil {
		for _, rec := range recs {
			f(rec.Links)
		}
	}
	p.mu.Lock()
	close(p.changed)
	p.changed = make(chan struct{})
	p.mu.Unlock()
	return len(recs), nil
}

// apply materializes recs (WAL seqs up to last) in one transaction.
func (s *Store) apply(ctx context.Context, recs []*walRecord, last uint64) (uint64, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit

	// 1. Segment frames first (v1 order), remembering where to roll back to.
	rollback := map[*segstore.Log]uint64{}
	committed := false
	defer func() {
		if !committed {
			for l, from := range rollback {
				_ = l.TruncateFrom(from)
			}
		}
	}()
	var copyRows [][]any
	var idx, seqs []int64
	var streams, hashes []string
	heads := map[string][2]any{}
	var leaves uint64
	for _, rec := range recs {
		for i, l := range rec.Links {
			seg, err := s.Log(l.StreamID)
			if err != nil {
				return 0, err
			}
			if _, ok := rollback[seg]; !ok {
				if seg.NextSeq() != uint64(l.Seq) { // a frame gap or leftovers: align with PostgreSQL first
					if err := s.reconcile(ctx, tx, l.StreamID, l.Seq-1); err != nil {
						return 0, err
					}
				}
				rollback[seg] = seg.NextSeq()
			}
			if _, err := seg.Append(uint64(l.Seq), encodeLink(l)); err != nil {
				return 0, err
			}
			occurred, err := time.Parse(time.RFC3339Nano, l.OccurredAt)
			if err != nil {
				return 0, err
			}
			copyRows = append(copyRows, []any{l.StreamID, l.Seq, l.EventID, occurred.UTC(), l.Actor, l.Action, l.Severity, l.Payload, l.Payload, l.PrevHash, l.EntryHash})
			heads[l.StreamID] = [2]any{l.EntryHash, l.Seq}
			leaf := rec.First + uint64(i)
			idx = append(idx, int64(leaf))
			streams = append(streams, l.StreamID)
			seqs = append(seqs, l.Seq)
			hashes = append(hashes, mmr.LeafHash(leaf, CanonicalEvent(l)).String())
			leaves = max(leaves, leaf+1)
		}
	}
	for l := range rollback {
		if err := l.Sync(); err != nil {
			return 0, err
		}
	}

	// 2. PostgreSQL, all in this transaction.
	for stream := range heads {
		if _, err := tx.Exec(ctx, `INSERT INTO streams (stream_id, latest_hash, seq_no) VALUES ($1, $2, 0) ON CONFLICT (stream_id) DO NOTHING`, stream, genesisHash); err != nil {
			return 0, err
		}
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"events"},
		[]string{"stream_id", "seq_no", "event_id", "occurred_at", "actor", "action", "severity", "payload", "payload_canonical", "prev_hash", "entry_hash"},
		pgx.CopyFromRows(copyRows)); err != nil {
		return 0, err
	}
	for stream, h := range heads {
		if _, err := tx.Exec(ctx, `UPDATE streams SET latest_hash = $2, seq_no = $3, updated_at = now() WHERE stream_id = $1`, stream, h[0], h[1]); err != nil {
			return 0, err
		}
	}
	for _, rec := range recs {
		if rec.Idem != nil {
			if err := s.saveIdempotency(ctx, tx, rec.Idem.Key, rec.Idem.Hash, rec.Idem.Status, rec.Idem.Body); err != nil {
				return 0, err
			}
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO mmr_leaves (leaf_index, stream_id, seq_no, leaf_hash)
		SELECT * FROM unnest($1::bigint[], $2::text[], $3::bigint[], $4::text[])
		ON CONFLICT (leaf_index) DO NOTHING`, idx, streams, seqs, hashes); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE projection_state SET wal_seq = $1, leaf_watermark = GREATEST(leaf_watermark, $2), updated_at = now() WHERE id = 1`,
		int64(last), int64(leaves)); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	committed = true
	return leaves, nil
}

// Barrier waits until PostgreSQL holds everything the log acknowledged before
// the call: read-your-writes for the log node's own read endpoints.
func (s *Store) Barrier(ctx context.Context) error {
	p := s.proj
	if p == nil || s.wal == nil || p.halted.Load() {
		return nil
	}
	target := s.wal.LastSeq()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for p.applied.Load() < target {
		p.mu.Lock()
		ch := p.changed
		p.mu.Unlock()
		if p.applied.Load() >= target {
			break
		}
		p.kick()
		select {
		case <-ch:
		case <-ctx.Done():
			return errors.New("projection is behind the log; try again")
		}
	}
	return nil
}

// ProjectionStatus reports how far PostgreSQL trails the log.
func (s *Store) ProjectionStatus() *ProjectionStatus {
	p := s.proj
	if p == nil || s.wal == nil {
		return nil
	}
	st := &ProjectionStatus{WALRecords: s.wal.LastSeq(), Applied: p.applied.Load(), LeafWatermark: p.leaves.Load(), Failures: p.failures.Load()}
	if st.WALRecords > st.Applied {
		st.Lag = st.WALRecords - st.Applied
	}
	if e := p.lastErr.Load(); e != nil {
		st.LastError = *e
	}
	if s.mmr != nil {
		st.RecoveredOnLog = s.mmr.startup.FromWAL
	}
	return st
}

var genesisHash = chain.Genesis

// StopProjector stops applying the log to PostgreSQL (tests and maintenance);
// acknowledged events stay in the WAL and are applied at the next start.
func (s *Store) StopProjector() {
	s.proj.close()
	s.proj.halted.Store(true)
}
