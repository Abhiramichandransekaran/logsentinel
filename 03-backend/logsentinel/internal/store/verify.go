package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"logsentinel/internal/canon"
	"logsentinel/internal/chain"
	"segstore"
)

// SourceReport is the result of walking one copy of the chain.
type SourceReport struct {
	Source      string             `json:"source"`
	Valid       bool               `json:"valid"`
	Verified    int64              `json:"verified_count"`
	Scanned     int64              `json:"scanned_count"`
	FirstBroken *chain.Break       `json:"first_broken,omitempty"`
	Trail       []chain.LinkStatus `json:"trail"`
	DurationMs  float64            `json:"duration_ms"`
}

// VerifyReport is returned by GET /v1/forensics/verify.
type VerifyReport struct {
	StreamID       string                 `json:"stream_id"`
	Valid          bool                   `json:"valid"`
	VerifiedCount  int64                  `json:"verified_count"`
	FirstBrokenSeq *int64                 `json:"first_broken_seq"`
	FirstBroken    *chain.Break           `json:"first_broken,omitempty"`
	HeadSeq        int64                  `json:"head_seq"`
	HeadHash       string                 `json:"head_hash"`
	Database       SourceReport           `json:"database"`
	Segments       SourceReport           `json:"segments"`
	CrossCheck     CrossCheck             `json:"cross_check"`
	SegmentFiles   []segstore.SegmentInfo `json:"segment_files"`
	DurationMs     float64                `json:"duration_ms"`
	VerifiedAt     time.Time              `json:"verified_at"`
}

// CrossCheck compares Postgres and segment entry hashes seq by seq.
type CrossCheck struct {
	Compared        int64  `json:"compared"`
	FirstDivergence *int64 `json:"first_divergence_seq"`
}

// ErrStreamNotFound is returned for unknown streams.
var ErrStreamNotFound = errors.New("stream not found")

// Verify audits a stream's chain in both stores against a consistent
// snapshot of the head (REPEATABLE READ), without blocking ingestion.
func (s *Store) Verify(ctx context.Context, stream string, trail int) (*VerifyReport, error) {
	started := time.Now()
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	rep := &VerifyReport{StreamID: stream, VerifiedAt: time.Now().UTC()}
	err = tx.QueryRow(ctx, `SELECT seq_no, latest_hash FROM streams WHERE stream_id = $1`, stream).Scan(&rep.HeadSeq, &rep.HeadHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrStreamNotFound
	}
	if err != nil {
		return nil, err
	}

	// ---- 1. PostgreSQL walk -------------------------------------------------
	t0 := time.Now()
	dbv := chain.NewVerifier(trail)
	dbHashes := make(map[int64]string, rep.HeadSeq)
	rows, err := tx.Query(ctx, `SELECT `+linkCols+` FROM events WHERE stream_id = $1 ORDER BY seq_no`, stream)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		l, payloadText, err := scanLink(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		dbHashes[l.Seq] = l.EntryHash
		// The searchable JSONB copy must still match the hashed canonical text.
		if c, err := canon.JSON([]byte(payloadText)); err != nil || c != l.Payload {
			dbv.Reject(l, chain.Break{Seq: l.Seq, EventID: l.EventID, Kind: "payload_mismatch",
				Reason: "payload JSONB was modified and no longer matches the hashed canonical payload"})
			continue
		}
		dbv.Check(l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if dbv.First == nil && (dbv.Verified != rep.HeadSeq || dbv.LastHash() != rep.HeadHash) {
		dbv.Fail(chain.Break{Seq: dbv.Verified + 1, Kind: "head_mismatch",
			Reason: fmt.Sprintf("stream head records seq %d but the chain ends at seq %d: tail records were deleted or the head was rewritten", rep.HeadSeq, dbv.Verified)})
	}
	rep.Database = report("postgres", dbv, time.Since(t0))

	// ---- 2. Segment walk + cross-check ---------------------------------------
	t1 := time.Now()
	segv := chain.NewVerifier(trail)
	log, err := s.Log(stream)
	if err != nil {
		return nil, err
	}
	stop := errors.New("stop")
	scanErr := log.Scan(1, func(seq uint64, data []byte) error {
		if int64(seq) > rep.HeadSeq {
			return stop // appended after our snapshot
		}
		l, err := decodeLink(data)
		if err != nil {
			segv.Fail(chain.Break{Seq: int64(seq), Kind: "storage_corrupt", Reason: "segment frame is not a valid record"})
			return stop
		}
		segv.Check(l)
		rep.CrossCheck.Compared++
		if h, ok := dbHashes[l.Seq]; (!ok || h != l.EntryHash) && rep.CrossCheck.FirstDivergence == nil {
			seqCopy := l.Seq
			rep.CrossCheck.FirstDivergence = &seqCopy
		}
		return nil
	})
	var se *segstore.ScanError
	switch {
	case errors.As(scanErr, &se):
		segv.Fail(chain.Break{Seq: int64(se.Seq), Kind: "storage_corrupt", Reason: "segment frame failed CRC/structure check: " + se.Err.Error()})
	case scanErr != nil && !errors.Is(scanErr, stop):
		return nil, scanErr
	}
	if segv.First == nil && segv.Verified < rep.HeadSeq {
		segv.Fail(chain.Break{Seq: segv.Verified + 1, Kind: "head_mismatch",
			Reason: fmt.Sprintf("segment files end at seq %d but the stream head is seq %d", segv.Verified, rep.HeadSeq)})
	}
	rep.Segments = report("segments", segv, time.Since(t1))
	rep.SegmentFiles = log.Segments()

	// ---- 3. Verdict ------------------------------------------------------------
	rep.Valid = rep.Database.Valid && rep.Segments.Valid && rep.CrossCheck.FirstDivergence == nil
	rep.VerifiedCount = min(rep.Database.Verified, rep.Segments.Verified)
	for _, b := range []*chain.Break{rep.Database.FirstBroken, rep.Segments.FirstBroken} {
		if b != nil && (rep.FirstBroken == nil || b.Seq < rep.FirstBroken.Seq) {
			rep.FirstBroken = b
		}
	}
	if d := rep.CrossCheck.FirstDivergence; d != nil && (rep.FirstBroken == nil || *d < rep.FirstBroken.Seq) {
		rep.FirstBroken = &chain.Break{Seq: *d, Kind: "divergence", Reason: "PostgreSQL and segment copies of this record disagree"}
	}
	if rep.FirstBroken != nil {
		seq := rep.FirstBroken.Seq
		rep.FirstBrokenSeq = &seq
	}
	rep.DurationMs = ms(time.Since(started))
	return rep, nil
}

func report(src string, v *chain.Verifier, d time.Duration) SourceReport {
	t := v.Trail()
	if t == nil {
		t = []chain.LinkStatus{}
	}
	return SourceReport{Source: src, Valid: v.First == nil, Verified: v.Verified, Scanned: v.Scanned, FirstBroken: v.First, Trail: t, DurationMs: ms(d)}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
