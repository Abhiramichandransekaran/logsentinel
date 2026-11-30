package store

// v2 Module II, milestone 3: the MMR log is authoritative.
//
// $LS_DATA_DIR/wal is a segment log of write-ahead records, one per ingested
// batch: the full hash-linked events, the MMR index of the first one, and the
// Idempotency-Key response. The MMR appender's committer writes and fsyncs the
// records of a group commit (BeforeCommit) before it commits their leaves, so
// every acknowledged event is in the WAL and in the tree. PostgreSQL and the
// segment files are filled from the WAL by the projector.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/jackc/pgx/v5"

	"logsentinel/internal/chain"
	"mmr"
	"segstore"
)

type walRecord struct {
	First uint64        `json:"first"` // MMR index of Links[0]
	Links []*chain.Link `json:"links"`
	Idem  *walIdem      `json:"idem,omitempty"`
}

type walIdem struct {
	Key    string          `json:"key"`
	Hash   string          `json:"hash"`
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

type head struct {
	seq  int64
	hash string
}

// pending: what the log holds that PostgreSQL does not yet.
type pending struct {
	ids  map[string]map[string]bool // stream -> event_id
	idem map[string]*walIdem
}

func (s *Store) openWAL() error {
	l, err := segstore.Open(filepath.Join(s.dataDir, "wal"), segstore.Options{MaxSegmentRecords: 4096, MaxSegmentBytes: 64 << 20})
	if err != nil {
		return fmt.Errorf("wal: %w", err)
	}
	if l.Recovery.TruncatedBytes > 0 {
		slog.Warn("wal torn tail repaired (never acknowledged)", "bytes", l.Recovery.TruncatedBytes)
	}
	s.wal = l
	s.heads = map[string]head{}
	s.pend = pending{ids: map[string]map[string]bool{}, idem: map[string]*walIdem{}}
	return nil
}

// walCommit is the appender's BeforeCommit: durable WAL first, then the tree.
func (s *Store) walCommit(first uint64, n int, recs [][]byte) error {
	var entries []mmr.Hash
	for _, r := range recs {
		if _, err := s.wal.Append(s.wal.NextSeq(), r); err != nil {
			return err
		}
		var rec walRecord
		if err := json.Unmarshal(r, &rec); err != nil {
			return err
		}
		for _, l := range rec.Links {
			h, err := parseHash(l.EntryHash)
			if err != nil {
				return err
			}
			entries = append(entries, h)
		}
	}
	if err := s.wal.Sync(); err != nil {
		return err
	}
	if s.xor == nil { // startup, before the xor log is open: nothing commits yet
		return nil
	}
	if s.xor.n != first || len(entries) != n {
		return fmt.Errorf("xor log at %d, commit of %d leaves at %d with %d entries", s.xor.n, n, first, len(entries))
	}
	if err := s.xor.append(entries); err != nil {
		return err
	}
	return s.xor.f.Sync()
}

// recoverWAL runs at startup before the appender exists: WAL records whose
// leaves the tree does not have (a crash between the WAL fsync and the tree
// commit) are appended now. Their events were never acknowledged, but they
// are durable in the log, so they are kept: exactly what a retry would write.
func (s *Store) recoverWAL(ctx context.Context, tree *mmr.DiskTree) (uint64, error) {
	var walSeq int64
	if err := s.Pool.QueryRow(ctx, `SELECT wal_seq FROM projection_state WHERE id = 1`).Scan(&walSeq); err != nil {
		return 0, err
	}
	if last := s.wal.LastSeq(); last < uint64(walSeq) {
		// The WAL is shorter than what PostgreSQL already applied: the data
		// directory was lost (e.g. Render free plan). Everything applied is in
		// PostgreSQL and mmr_leaves; start the WAL numbering over from here.
		slog.Warn("wal is behind the projection (data directory lost); re-basing", "wal_last", last, "applied", walSeq)
		if _, err := s.Pool.Exec(ctx, `UPDATE projection_state SET wal_seq = $1, updated_at = now() WHERE id = 1`, int64(last)); err != nil {
			return 0, err
		}
		walSeq = int64(last)
	}
	var recovered uint64
	err := s.wal.Scan(uint64(walSeq)+1, func(_ uint64, data []byte) error {
		var rec walRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			return err
		}
		s.markPending(&rec)
		end := rec.First + uint64(len(rec.Links))
		if end <= tree.Leaves() {
			return nil // already in the tree
		}
		if rec.First != tree.Leaves() {
			return fmt.Errorf("wal record for leaves [%d,%d) does not continue the tree at %d", rec.First, end, tree.Leaves())
		}
		leaves := make([]mmr.Hash, len(rec.Links))
		refs := make([][]byte, len(rec.Links))
		for i, l := range rec.Links {
			leaves[i] = mmr.LeafHash(rec.First+uint64(i), CanonicalEvent(l))
			refs[i] = encodeLeafRef(l.StreamID, l.Seq)
		}
		if err := tree.Append(leaves, refs); err != nil {
			return err
		}
		recovered += uint64(len(rec.Links))
		return nil
	})
	return recovered, err
}

// head returns a stream's chain head: memory first (this node is the only
// writer), PostgreSQL the first time. Caller holds the stream lock.
func (s *Store) head(ctx context.Context, stream string) (head, error) {
	s.pendMu.Lock()
	h, ok := s.heads[stream]
	s.pendMu.Unlock()
	if ok {
		return h, nil
	}
	h = head{0, chain.Genesis}
	err := s.Pool.QueryRow(ctx, `SELECT seq_no, latest_hash FROM streams WHERE stream_id = $1`, stream).Scan(&h.seq, &h.hash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return h, err
	}
	s.pendMu.Lock()
	s.heads[stream] = h
	s.pendMu.Unlock()
	return h, nil
}

func (s *Store) pendingIDs(stream string, ids []string) map[string]bool {
	out := map[string]bool{}
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	if p := s.pend.ids[stream]; p != nil {
		for _, id := range ids {
			if p[id] {
				out[id] = true
			}
		}
	}
	return out
}

func (s *Store) pendingIdem(key string) (*walIdem, bool) {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	p, ok := s.pend.idem[key]
	return p, ok
}

func (s *Store) markPending(rec *walRecord) {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	for _, l := range rec.Links {
		m := s.pend.ids[l.StreamID]
		if m == nil {
			m = map[string]bool{}
			s.pend.ids[l.StreamID] = m
		}
		m[l.EventID] = true
	}
	if rec.Idem != nil {
		s.pend.idem[rec.Idem.Key] = rec.Idem
	}
}

func (s *Store) afterAppend(stream string, rec *walRecord, seq int64, hash string) {
	s.markPending(rec)
	s.pendMu.Lock()
	s.heads[stream] = head{seq, hash}
	s.pendMu.Unlock()
}

// projected forgets pending entries once PostgreSQL holds them.
func (s *Store) projected(recs []*walRecord) {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	for _, rec := range recs {
		for _, l := range rec.Links {
			if m := s.pend.ids[l.StreamID]; m != nil {
				delete(m, l.EventID)
				if len(m) == 0 {
					delete(s.pend.ids, l.StreamID)
				}
			}
		}
		if rec.Idem != nil {
			delete(s.pend.idem, rec.Idem.Key)
		}
	}
}

// forgetStream drops a reset stream's cached head. Caller holds the stream lock.
func (s *Store) forgetStream(stream string) {
	s.pendMu.Lock()
	delete(s.heads, stream)
	s.pendMu.Unlock()
}
