package store

// v2 Module II, milestone 4: cross-store XOR commitments.
//
// The log node keeps $LS_DATA_DIR/xor.bin: for every MMR leaf i, 32 bytes =
// XOR of the entry_hash of leaves 0..i (as the log committed them). It is
// written in the appender's BeforeCommit together with the WAL, so it always
// covers exactly the tree. Any range [lo, hi) has the log-side XOR
// at(hi-1) ^ at(lo-1) in O(1).
//
// PostgreSQL's side is the XOR of the materialized events.entry_hash of the
// same leaves, computed by PostgreSQL itself (bit_xor over four 64-bit lanes)
// so no rows leave the database. Equal XORs over a range mean the projection
// holds exactly the log's entries there; checkpoint anchors sign it, and
// bisection uses it to find the first leaf where the two stores disagree.

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"mmr"
)

type xorLog struct {
	mu   sync.Mutex
	f    *os.File
	n    uint64 // leaves covered
	last mmr.Hash
}

func (s *Store) openXOR(ctx context.Context, treeSize uint64) error {
	f, err := os.OpenFile(filepath.Join(s.dataDir, "xor.bin"), os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	x := &xorLog{f: f, n: uint64(st.Size()) / 32}
	if x.n > treeSize { // a torn or foreign tail: the tree is the authority on length
		x.n = treeSize
		if err := f.Truncate(int64(treeSize) * 32); err != nil {
			f.Close()
			return err
		}
	}
	if x.n > 0 {
		if x.last, err = x.at(x.n - 1); err != nil {
			f.Close()
			return err
		}
	}
	// Leaves from before this file existed (Module I data, or a lost disk):
	// start the log-side XOR from what PostgreSQL holds now.
	if x.n < treeSize {
		slog.Info("xor log: initialising from PostgreSQL", "from", x.n, "to", treeSize)
		const chunk = 4096
		for lo := x.n; lo < treeSize; lo += chunk {
			hi := min(lo+chunk, treeSize)
			hashes, err := s.entryHashes(ctx, lo, hi)
			if err != nil {
				f.Close()
				return err
			}
			if err := x.append(hashes); err != nil {
				f.Close()
				return err
			}
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
	}
	s.xor = x
	return nil
}

// entryHashes lists the materialized entry_hash of leaves [lo, hi) (zero
// where PostgreSQL has no row).
func (s *Store) entryHashes(ctx context.Context, lo, hi uint64) ([]mmr.Hash, error) {
	out := make([]mmr.Hash, hi-lo)
	rows, err := s.Pool.Query(ctx, `SELECT m.leaf_index, e.entry_hash FROM mmr_leaves m
		JOIN events e ON e.stream_id = m.stream_id AND e.seq_no = m.seq_no
		WHERE m.leaf_index >= $1 AND m.leaf_index < $2`, int64(lo), int64(hi))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var idx int64
		var h string
		if err := rows.Scan(&idx, &h); err != nil {
			return nil, err
		}
		if b, err := hex.DecodeString(h); err == nil && len(b) == 32 {
			out[uint64(idx)-lo] = mmr.Hash(b)
		}
	}
	return out, rows.Err()
}

func (x *xorLog) at(i uint64) (mmr.Hash, error) {
	var h mmr.Hash
	_, err := x.f.ReadAt(h[:], int64(i)*32)
	return h, err
}

// append adds leaves in order (caller syncs). Committer-only after startup.
func (x *xorLog) append(entries []mmr.Hash) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	buf := make([]byte, 0, 32*len(entries))
	cur := x.last
	for _, e := range entries {
		for k := range cur {
			cur[k] ^= e[k]
		}
		buf = append(buf, cur[:]...)
	}
	if _, err := x.f.WriteAt(buf, int64(x.n)*32); err != nil {
		return err
	}
	x.n += uint64(len(entries))
	x.last = cur
	return nil
}

// Prefix is the log-side XOR of leaves [0, n).
func (x *xorLog) prefix(n uint64) (mmr.Hash, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if n == 0 {
		return mmr.Hash{}, nil
	}
	if n > x.n {
		return mmr.Hash{}, fmt.Errorf("xor log covers %d leaves, asked for %d", x.n, n)
	}
	return x.at(n - 1)
}

func xorHash(a, b mmr.Hash) mmr.Hash {
	for k := range a {
		a[k] ^= b[k]
	}
	return a
}

// LogXOR is the log's XOR of entry_hash over leaves [lo, hi).
func (s *Store) LogXOR(lo, hi uint64) (mmr.Hash, error) {
	if s.xor == nil {
		return mmr.Hash{}, fmt.Errorf("no xor log on this node")
	}
	a, err := s.xor.prefix(lo)
	if err != nil {
		return a, err
	}
	b, err := s.xor.prefix(hi)
	return xorHash(a, b), err
}

// PGXOR is PostgreSQL's XOR of the materialized entry_hash of leaves [lo, hi),
// computed inside PostgreSQL.
func (s *Store) PGXOR(ctx context.Context, lo, hi uint64) (mmr.Hash, error) {
	var lanes [4]int64
	err := s.Pool.QueryRow(ctx, `SELECT
		coalesce(bit_xor(('x' || substr(e.entry_hash,  1, 16))::bit(64)::bigint), 0),
		coalesce(bit_xor(('x' || substr(e.entry_hash, 17, 16))::bit(64)::bigint), 0),
		coalesce(bit_xor(('x' || substr(e.entry_hash, 33, 16))::bit(64)::bigint), 0),
		coalesce(bit_xor(('x' || substr(e.entry_hash, 49, 16))::bit(64)::bigint), 0)
		FROM mmr_leaves m JOIN events e ON e.stream_id = m.stream_id AND e.seq_no = m.seq_no
		WHERE m.leaf_index >= $1 AND m.leaf_index < $2`, int64(lo), int64(hi)).Scan(&lanes[0], &lanes[1], &lanes[2], &lanes[3])
	var h mmr.Hash
	for k, l := range lanes {
		binary.BigEndian.PutUint64(h[k*8:], uint64(l))
	}
	return h, err
}
