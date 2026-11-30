// Package store owns LogSentinel's two persistence layers - PostgreSQL (chain
// heads, searchable metadata, idempotency) and the immutable segment files -
// and keeps them consistent.
package store

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"logsentinel/internal/canon"
	"logsentinel/internal/chain"
	"segstore"
)

//go:embed migrations/001_schema.sql
var schemaSQL string

//go:embed migrations/002_users.sql
var usersSQL string

//go:embed migrations/003_mmr.sql
var mmrSQL string

//go:embed migrations/004_agent_epochs.sql
var agentEpochsSQL string

//go:embed migrations/005_projection.sql
var projectionSQL string

//go:embed migrations/006_checkpoints.sql
var checkpointsSQL string

// Store is safe for concurrent use.
type Store struct {
	Pool    *pgxpool.Pool
	dataDir string
	segOpts segstore.Options

	locks sync.Map // stream_id -> *sync.Mutex (orders segment appends in-process)

	mmr *mmrState // the Merkle Mountain Range beside PostgreSQL (v2 Module I)

	segMu sync.Mutex
	segs  map[string]*segstore.Log

	// v2 Module II milestone 3: the log is authoritative (logstate.go, projector.go).
	wal    *segstore.Log
	pendMu sync.Mutex
	heads  map[string]head
	pend   pending
	proj   *projector
	xor    *xorLog // milestone 4: log-side XOR of entry hashes per leaf

	// OnProjected, if set, receives every event once PostgreSQL holds it (in
	// the projector goroutine, in log order): v2 Module III feeds its stream
	// engine from here.
	OnProjected func(links []*chain.Link)
}

// OpenPool connects without a log: for stateless API nodes (LS_ROLE=api),
// which only read PostgreSQL (keys, agent epochs) and forward writes to the
// log node. The log node runs the migrations.
func OpenPool(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to postgres: %w", err)
	}
	return &Store{Pool: pool, segs: map[string]*segstore.Log{}}, nil
}

// Open connects, migrates and reconciles segment files with the database.
func Open(ctx context.Context, databaseURL, dataDir string, segOpts segstore.Options) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	if cfg.MaxConns < 16 {
		cfg.MaxConns = 16
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to postgres: %w", err)
	}
	s := &Store{Pool: pool, dataDir: dataDir, segOpts: segOpts, segs: map[string]*segstore.Log{}}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "segments"), 0o755); err != nil {
		return nil, err
	}
	if err := s.reconcileAll(ctx); err != nil {
		return nil, err
	}
	if err := s.openWAL(); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.openMMR(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("mmr: %w", err)
	}
	if err := s.openXOR(ctx, s.mmr.tree.Leaves()); err != nil {
		s.Close()
		return nil, fmt.Errorf("xor log: %w", err)
	}
	if err := s.startProjector(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("projector: %w", err)
	}
	return s, nil
}

func (s *Store) migrate(ctx context.Context) error {
	for i, sql := range []string{schemaSQL, usersSQL, mmrSQL, agentEpochsSQL, projectionSQL, checkpointsSQL} {
		if _, err := s.Pool.Exec(ctx, sql); err != nil {
			return fmt.Errorf("migrate %03d: %w", i+1, err)
		}
	}
	// Hand-made tables may contain extra NOT NULL columns we don't know how to
	// fill; report them clearly instead of failing on the first insert.
	rows, err := s.Pool.Query(ctx, `
		SELECT table_name, column_name FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name IN ('events','streams','idempotency_keys','users','sessions')
		  AND is_nullable = 'NO' AND column_default IS NULL
		  AND column_name NOT IN ('stream_id','seq_no','event_id','occurred_at','actor','action','severity',
		      'payload','payload_canonical','prev_hash','entry_hash','latest_hash','key','request_hash',
		      'username','display_name','password_hash','role','token_hash','expires_at')`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var unknown []string
	for rows.Next() {
		var t, c string
		if err := rows.Scan(&t, &c); err != nil {
			return err
		}
		unknown = append(unknown, t+"."+c)
	}
	if len(unknown) > 0 {
		return fmt.Errorf("schema has NOT NULL columns LogSentinel does not populate: %v (give them a DEFAULT or make them nullable)", unknown)
	}
	return rows.Err()
}

// Close releases resources.
func (s *Store) Close() {
	s.proj.close() // applies what is durable, then stops
	if err := s.CloseMMR(); err != nil {
		slog.Warn("mmr close", "err", err)
	}
	if s.wal != nil {
		_ = s.wal.Close()
	}
	if s.xor != nil {
		_ = s.xor.f.Close()
	}
	s.segMu.Lock()
	for _, l := range s.segs {
		l.Close()
	}
	s.segMu.Unlock()
	s.Pool.Close()
}

func (s *Store) lock(stream string) func() {
	m, _ := s.locks.LoadOrStore(stream, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (s *Store) segDir(stream string) string { return filepath.Join(s.dataDir, "segments", stream) }

// Log returns (opening if needed) the segment log for a stream.
func (s *Store) Log(stream string) (*segstore.Log, error) {
	s.segMu.Lock()
	defer s.segMu.Unlock()
	if l, ok := s.segs[stream]; ok {
		return l, nil
	}
	l, err := segstore.Open(s.segDir(stream), s.segOpts)
	if err != nil {
		return nil, err
	}
	if l.Recovery.TruncatedBytes > 0 {
		slog.Warn("segment torn tail repaired", "stream", stream, "bytes", l.Recovery.TruncatedBytes)
	}
	s.segs[stream] = l
	return l, nil
}

// encodeLink is the on-disk frame payload: the full hashed record.
func encodeLink(l *chain.Link) []byte {
	b, _ := json.Marshal(l) // Link has only string/int fields; payload is a JSON *string*
	return b
}

func decodeLink(b []byte) (*chain.Link, error) {
	var l chain.Link
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

// reconcileAll aligns every stream's segment log with its committed DB head.
func (s *Store) reconcileAll(ctx context.Context) error {
	rows, err := s.Pool.Query(ctx, `SELECT stream_id, seq_no FROM streams`)
	if err != nil {
		return err
	}
	heads := map[string]int64{}
	for rows.Next() {
		var id string
		var seq int64
		if err := rows.Scan(&id, &seq); err != nil {
			rows.Close()
			return err
		}
		heads[id] = seq
	}
	rows.Close()
	for id, head := range heads {
		unlock := s.lock(id)
		err := s.reconcile(ctx, s.Pool, id, head)
		unlock()
		if err != nil {
			slog.Error("segment reconcile failed", "stream", id, "err", err)
		}
	}
	return nil
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// reconcile makes the segment log end exactly at dbHead. Called with the
// stream lock held. Frames beyond the DB head come from a crash between
// segment write and commit and are rolled back; missing frames (crash after
// commit, or a segment directory restored from backup) are back-filled.
func (s *Store) reconcile(ctx context.Context, q querier, stream string, dbHead int64) error {
	l, err := s.Log(stream)
	if err != nil {
		return err
	}
	last := int64(l.LastSeq())
	if last > dbHead {
		slog.Warn("segment ahead of database; rolling back uncommitted frames", "stream", stream, "segment_head", last, "db_head", dbHead)
		return l.TruncateFrom(uint64(dbHead + 1))
	}
	if last == dbHead {
		return nil
	}
	slog.Info("back-filling segment from database", "stream", stream, "from", last+1, "to", dbHead)
	rows, err := q.Query(ctx, `SELECT `+linkCols+` FROM events WHERE stream_id=$1 AND seq_no > $2 AND seq_no <= $3 ORDER BY seq_no`, stream, last, dbHead)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		lk, _, err := scanLink(rows)
		if err != nil {
			return err
		}
		if _, err := l.Append(uint64(lk.Seq), encodeLink(lk)); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return l.Sync()
}

const linkCols = `stream_id, seq_no, event_id, occurred_at, actor, action, severity, payload_canonical, prev_hash, entry_hash, payload::text`

func scanLink(rows pgx.Rows) (*chain.Link, string, error) {
	var l chain.Link
	var occurred time.Time
	var canonical *string
	var payloadText string
	if err := rows.Scan(&l.StreamID, &l.Seq, &l.EventID, &occurred, &l.Actor, &l.Action, &l.Severity, &canonical, &l.PrevHash, &l.EntryHash, &payloadText); err != nil {
		return nil, "", err
	}
	l.OccurredAt = canon.Time(occurred)
	if canonical != nil {
		l.Payload = *canonical
	}
	return &l, payloadText, nil
}
