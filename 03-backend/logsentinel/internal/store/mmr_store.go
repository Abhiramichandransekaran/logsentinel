package store

// ---- the MMR next to PostgreSQL ------------------------------------------------
//
// PostgreSQL stays the source of truth (Module I). After an ingest commits,
// its events are appended to one global Merkle Mountain Range on this
// instance's disk ($LS_DATA_DIR/mmr) and recorded in mmr_leaves. Startup
// reconciles the two, so a lost disk (Render free plan) or a crash between
// the steps heals itself. One app instance per database: the tree lives on
// the instance's disk.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"logsentinel/internal/chain"
	"mmr"
	"mmr/pagestore"
)

// MMRStartup says what reconciliation did when the store opened.
type MMRStartup struct {
	MovedAside string `json:"moved_aside,omitempty"` // a damaged or foreign tree directory renamed to this
	Rebuilt    uint64 `json:"rebuilt"`               // leaves re-appended from mmr_leaves (lost disk)
	Replayed   uint64 `json:"replayed"`              // mmr_leaves rows restored from the tree (crash after commit)
	CaughtUp   uint64 `json:"caught_up"`             // events that had no leaf yet
	Gap        bool   `json:"gap,omitempty"`         // mmr_leaves had a gap; rows after it were re-derived
	FromWAL    uint64 `json:"from_wal"`              // leaves re-appended from the WAL (crash before the tree commit)
}

// MMRStatus is reported in /v1/stats.
type MMRStatus struct {
	Size           uint64     `json:"size"`
	Root           string     `json:"root"`
	AppendFailures int64      `json:"append_failures"`
	Startup        MMRStartup `json:"startup"`
}

type mmrState struct {
	tree     *mmr.DiskTree
	app      *mmr.Appender
	closed   atomic.Bool
	failures atomic.Int64
	startup  MMRStartup
}

const mmrBatch = 4096

type leafRow struct {
	index  uint64
	stream string
	seq    int64
	hash   string
}

func (s *Store) openMMR(ctx context.Context) error {
	dir := filepath.Join(s.dataDir, "mmr")
	st := &mmrState{}
	tree, err := openTree(dir)
	if err != nil {
		if tree, err = s.moveAside(dir, st, err); err != nil {
			return err
		}
	}
	fail := func(err error) error { tree.Close(); return err }

	rows, err := s.loadLeafRows(ctx)
	if err != nil {
		return fail(err)
	}
	prefix := uint64(0) // rows 0..prefix-1 have leaf_index == position
	for prefix < uint64(len(rows)) && rows[prefix].index == prefix {
		prefix++
	}
	if prefix < uint64(len(rows)) {
		st.startup.Gap = true
		slog.Warn("mmr_leaves has a gap; rows after it will be re-derived", "gap_at", prefix, "rows", len(rows))
		if _, err := s.Pool.Exec(ctx, `DELETE FROM mmr_leaves WHERE leaf_index >= $1`, int64(prefix)); err != nil {
			return fail(err)
		}
		rows = rows[:prefix]
	}

	// Where both have leaves, the tree and the table must agree; otherwise the
	// directory belongs to another history (e.g. after a database reset).
	for i := uint64(0); i < min(tree.Leaves(), prefix); i++ {
		if node, err := tree.Node(mmr.LeafPos(i)); err == nil && node.String() == rows[i].hash {
			continue
		}
		tree.Close()
		if tree, err = s.moveAside(dir, st, fmt.Errorf("leaf %d differs from mmr_leaves", i)); err != nil {
			return err
		}
		break
	}

	// Lost or shorter disk: re-append the stored leaf hashes.
	for tree.Leaves() < prefix {
		from := tree.Leaves()
		to := min(prefix, from+mmrBatch)
		leaves := make([]mmr.Hash, 0, to-from)
		refs := make([][]byte, 0, to-from)
		for _, r := range rows[from:to] {
			h, err := parseHash(r.hash)
			if err != nil {
				return fail(fmt.Errorf("mmr_leaves %d: %w", r.index, err))
			}
			leaves = append(leaves, h)
			refs = append(refs, encodeLeafRef(r.stream, r.seq))
		}
		if err := tree.Append(leaves, refs); err != nil {
			return fail(err)
		}
		st.startup.Rebuilt += to - from
	}

	// Crash between the tree commit and the table insert: restore the rows.
	if tree.Leaves() > prefix {
		var batch []leafRow
		for i := prefix; i < tree.Leaves(); i++ {
			ref, err := tree.LeafRef(i)
			if err != nil {
				return fail(err)
			}
			stream, seq, err := decodeLeafRef(ref)
			if err != nil {
				return fail(fmt.Errorf("leaf %d: %w", i, err))
			}
			node, err := tree.Node(mmr.LeafPos(i))
			if err != nil {
				return fail(err)
			}
			batch = append(batch, leafRow{i, stream, seq, node.String()})
		}
		if err := s.insertLeafRows(ctx, batch); err != nil {
			return fail(err)
		}
		st.startup.Replayed = uint64(len(batch))
	}

	// v2 Module II: WAL records the tree does not have yet. Before catchUp,
	// whose appends would otherwise take their leaf indices.
	if st.startup.FromWAL, err = s.recoverWAL(ctx, tree); err != nil {
		return fail(fmt.Errorf("wal recovery: %w", err))
	}

	// Events that never got a leaf (an append failed, or data from before
	// Module I): append them in ingest order.
	n, err := s.catchUp(ctx, tree)
	st.startup.CaughtUp = n
	if err != nil {
		return fail(err)
	}

	if st.app, err = mmr.NewAppender(tree, mmr.AppenderOptions{BeforeCommit: s.walCommit}); err != nil {
		return fail(err)
	}
	st.tree = tree
	s.mmr = st
	slog.Info("mmr ready", "leaves", tree.Leaves(), "root", tree.Root().String()[:16],
		"rebuilt", st.startup.Rebuilt, "replayed", st.startup.Replayed, "caught_up", st.startup.CaughtUp)
	return nil
}

func openTree(dir string) (*mmr.DiskTree, error) {
	fs, err := pagestore.NewOSFS(dir)
	if err != nil {
		return nil, err
	}
	tree, _, err := mmr.OpenDiskTree(fs, mmr.DiskOptions{})
	return tree, err
}

// moveAside renames an unusable tree directory and opens an empty one; the
// caller then rebuilds it from mmr_leaves.
func (s *Store) moveAside(dir string, st *mmrState, why error) (*mmr.DiskTree, error) {
	aside := fmt.Sprintf("%s.broken-%d", dir, time.Now().UnixNano())
	if err := os.Rename(dir, aside); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("mmr unusable (%v) and could not be moved aside: %w", why, err)
	}
	slog.Warn("mmr directory unusable, rebuilding from mmr_leaves", "reason", why, "moved_to", aside)
	st.startup.MovedAside = filepath.Base(aside)
	return openTree(dir)
}

func (s *Store) loadLeafRows(ctx context.Context) ([]leafRow, error) {
	rows, err := s.Pool.Query(ctx, `SELECT leaf_index, stream_id, seq_no, leaf_hash FROM mmr_leaves ORDER BY leaf_index`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []leafRow
	for rows.Next() {
		var r leafRow
		var idx int64
		if err := rows.Scan(&idx, &r.stream, &r.seq, &r.hash); err != nil {
			return nil, err
		}
		r.index = uint64(idx)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) insertLeafRows(ctx context.Context, rows []leafRow) error {
	for len(rows) > 0 {
		chunk := rows[:min(len(rows), mmrBatch)]
		rows = rows[len(chunk):]
		idx := make([]int64, len(chunk))
		streams := make([]string, len(chunk))
		seqs := make([]int64, len(chunk))
		hashes := make([]string, len(chunk))
		for i, r := range chunk {
			idx[i], streams[i], seqs[i], hashes[i] = int64(r.index), r.stream, r.seq, r.hash
		}
		if _, err := s.Pool.Exec(ctx, `
			INSERT INTO mmr_leaves (leaf_index, stream_id, seq_no, leaf_hash)
			SELECT * FROM unnest($1::bigint[], $2::text[], $3::bigint[], $4::text[])
			ON CONFLICT (leaf_index) DO NOTHING`, idx, streams, seqs, hashes); err != nil {
			return err
		}
	}
	return nil
}

// catchUp appends, directly to the tree (before the appender starts), every
// event with no mmr_leaves row for its (stream_id, seq_no).
func (s *Store) catchUp(ctx context.Context, tree *mmr.DiskTree) (uint64, error) {
	var total uint64
	for {
		rows, err := s.Pool.Query(ctx, `SELECT `+linkCols+` FROM events e
			WHERE NOT EXISTS (SELECT 1 FROM mmr_leaves m WHERE m.stream_id = e.stream_id AND m.seq_no = e.seq_no)
			ORDER BY e.ingested_at, e.stream_id, e.seq_no LIMIT $1`, mmrBatch)
		if err != nil {
			return total, err
		}
		var links []*chain.Link
		for rows.Next() {
			l, _, err := scanLink(rows)
			if err != nil {
				rows.Close()
				return total, err
			}
			links = append(links, l)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return total, err
		}
		if len(links) == 0 {
			return total, nil
		}
		first := tree.Leaves()
		leaves := make([]mmr.Hash, len(links))
		refs := make([][]byte, len(links))
		batch := make([]leafRow, len(links))
		for i, l := range links {
			leaves[i] = mmr.LeafHash(first+uint64(i), CanonicalEvent(l))
			refs[i] = encodeLeafRef(l.StreamID, l.Seq)
			batch[i] = leafRow{first + uint64(i), l.StreamID, l.Seq, leaves[i].String()}
		}
		if err := tree.Append(leaves, refs); err != nil {
			return total, err
		}
		if err := s.insertLeafRows(ctx, batch); err != nil {
			return total, err
		}
		total += uint64(len(links))
	}
}

// MMR returns the tree, or nil when it is closed or was never opened.
func (s *Store) MMR() *mmr.DiskTree {
	if s.mmr == nil || s.mmr.closed.Load() {
		return nil
	}
	return s.mmr.tree
}

// MMRStatus reports the tree head, append failures and the startup report.
func (s *Store) MMRStatus() MMRStatus {
	if s.mmr == nil {
		return MMRStatus{}
	}
	h := s.mmr.tree.Head()
	return MMRStatus{Size: h.Size, Root: h.Root.String(), AppendFailures: s.mmr.failures.Load(), Startup: s.mmr.startup}
}

// CloseMMR stops the appender and closes the tree. Ingests keep working; their
// events are caught up at the next startup.
func (s *Store) CloseMMR() error {
	st := s.mmr
	if st == nil || !st.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := st.app.Close()
	if cerr := st.tree.Close(); err == nil {
		err = cerr
	}
	return err
}

// LeafFor returns the newest MMR leaf recorded for an event.
func (s *Store) LeafFor(ctx context.Context, stream string, seq int64) (uint64, bool, error) {
	var idx int64
	err := s.Pool.QueryRow(ctx, `SELECT leaf_index FROM mmr_leaves WHERE stream_id = $1 AND seq_no = $2
		ORDER BY leaf_index DESC LIMIT 1`, stream, seq).Scan(&idx)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return uint64(idx), err == nil, err
}

// EventLink returns one event as stored in PostgreSQL (nil if absent).
func (s *Store) EventLink(ctx context.Context, stream string, seq int64) (*chain.Link, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+linkCols+` FROM events WHERE stream_id = $1 AND seq_no = $2`, stream, seq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	l, _, err := scanLink(rows)
	return l, err
}
