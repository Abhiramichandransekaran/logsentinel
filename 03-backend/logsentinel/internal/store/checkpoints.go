package store

import (
	"context"
	"encoding/json"
	"fmt"

	"logsentinel/internal/checkpoint"
	"mmr"
)

// LeafHashes returns mmr_leaves.leaf_hash for [lo, hi); an error if PostgreSQL
// does not have all of them yet.
func (s *Store) LeafHashes(ctx context.Context, lo, hi uint64) ([]mmr.Hash, error) {
	rows, err := s.Pool.Query(ctx, `SELECT leaf_index, leaf_hash FROM mmr_leaves WHERE leaf_index >= $1 AND leaf_index < $2 ORDER BY leaf_index`, int64(lo), int64(hi))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]mmr.Hash, 0, hi-lo)
	for rows.Next() {
		var idx int64
		var h string
		if err := rows.Scan(&idx, &h); err != nil {
			return nil, err
		}
		if uint64(idx) != lo+uint64(len(out)) {
			return nil, fmt.Errorf("mmr_leaves has no row %d yet", lo+uint64(len(out)))
		}
		hh, err := parseHash(h)
		if err != nil {
			return nil, err
		}
		out = append(out, hh)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if uint64(len(out)) != hi-lo {
		return nil, fmt.Errorf("mmr_leaves has %d of %d rows in [%d,%d)", len(out), hi-lo, lo, hi)
	}
	return out, nil
}

// LastAnchorSize is the size of the newest checkpoint anchor (0 if none).
func (s *Store) LastAnchorSize(ctx context.Context) (uint64, error) {
	var n int64
	err := s.Pool.QueryRow(ctx, `SELECT coalesce(max(size), 0) FROM checkpoints`).Scan(&n)
	return uint64(n), err
}

// InsertAnchor stores a quorum-signed anchor (first one wins).
func (s *Store) InsertAnchor(ctx context.Context, a checkpoint.Anchor) error {
	sigs, _ := json.Marshal(a.Signatures)
	_, err := s.Pool.Exec(ctx, `INSERT INTO checkpoints (size, root, pg_xor, signatures) VALUES ($1, $2, $3, $4) ON CONFLICT (size) DO NOTHING`,
		int64(a.Size), a.Root, a.PGXOR, sigs)
	return err
}

// Anchors returns the newest anchors.
func (s *Store) Anchors(ctx context.Context, limit int) ([]checkpoint.Anchor, error) {
	rows, err := s.Pool.Query(ctx, `SELECT size, root, pg_xor, signatures, created_at FROM checkpoints ORDER BY size DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []checkpoint.Anchor
	for rows.Next() {
		var a checkpoint.Anchor
		var size int64
		var sigs []byte
		if err := rows.Scan(&size, &a.Root, &a.PGXOR, &sigs, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.Size = uint64(size)
		_ = json.Unmarshal(sigs, &a.Signatures)
		out = append(out, a)
	}
	return out, rows.Err()
}
