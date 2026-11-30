package store

// v2 Module II: the agent epoch registry (sigauth.EpochStore) in PostgreSQL,
// so every stateless API node sees the same epochs.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"sigauth"
)

// AgentEpochs implements sigauth.EpochStore.
type AgentEpochs struct{ s *Store }

// AgentEpochs returns the registry backed by this store.
func (s *Store) AgentEpochs() *AgentEpochs { return &AgentEpochs{s: s} }

var _ sigauth.EpochStore = (*AgentEpochs)(nil)

func (a *AgentEpochs) Enroll(ctx context.Context, agent string, pub ed25519.PublicKey) error {
	return pgx.BeginFunc(ctx, a.s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('agent_epochs:' || $1))`, agent); err != nil {
			return err
		}
		var stored []byte
		err := tx.QueryRow(ctx, `SELECT public_key FROM agent_epochs WHERE agent_id = $1 AND epoch = 0`, agent).Scan(&stored)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return err
		case ed25519.PublicKey(stored).Equal(pub):
			return nil
		default:
			slog.Warn("agent re-enrolled with a new epoch-0 key: its old epochs are dropped", "agent", agent)
			if _, err := tx.Exec(ctx, `DELETE FROM agent_epochs WHERE agent_id = $1`, agent); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO agent_epochs (agent_id, epoch, public_key) VALUES ($1, 0, $2)`, agent, []byte(pub))
		return err
	})
}

const epochCols = `epoch, public_key, opened_at, closed_at, events`

func scanEpoch(row pgx.Row) (sigauth.EpochInfo, error) {
	var e sigauth.EpochInfo
	var epoch int64
	var pub []byte
	var opened, closed *time.Time
	if err := row.Scan(&epoch, &pub, &opened, &closed, &e.Events); err != nil {
		return e, err
	}
	e.Epoch, e.PublicKey = uint64(epoch), pub
	if opened != nil {
		e.OpenedAt = *opened
	}
	if closed != nil {
		e.ClosedAt = *closed
	}
	return e, nil
}

func (a *AgentEpochs) Latest(ctx context.Context, agent string) (sigauth.EpochInfo, error) {
	e, err := scanEpoch(a.s.Pool.QueryRow(ctx, `SELECT `+epochCols+` FROM agent_epochs WHERE agent_id = $1 ORDER BY epoch DESC LIMIT 1`, agent))
	if errors.Is(err, pgx.ErrNoRows) {
		return e, sigauth.ErrNotEnrolled
	}
	return e, err
}

func (a *AgentEpochs) Get(ctx context.Context, agent string, epoch uint64) (sigauth.EpochInfo, bool, error) {
	e, err := scanEpoch(a.s.Pool.QueryRow(ctx, `SELECT `+epochCols+` FROM agent_epochs WHERE agent_id = $1 AND epoch = $2`, agent, int64(epoch)))
	if errors.Is(err, pgx.ErrNoRows) {
		return e, false, nil
	}
	return e, err == nil, err
}

func (a *AgentEpochs) Advance(ctx context.Context, agent string, anns []sigauth.Announcement, now time.Time) error {
	return pgx.BeginFunc(ctx, a.s.Pool, func(tx pgx.Tx) error {
		for _, ann := range anns {
			tag, err := tx.Exec(ctx, `
				INSERT INTO agent_epochs (agent_id, epoch, public_key, announced_at)
				SELECT $1::text, $2::bigint, $3::bytea, $4::timestamptz WHERE EXISTS (SELECT 1 FROM agent_epochs WHERE agent_id = $1::text AND epoch = $2::bigint - 1)
				ON CONFLICT (agent_id, epoch) DO NOTHING`,
				agent, int64(ann.Epoch), []byte(ann.PublicKey), time.UnixMilli(ann.OpenedAtMs))
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				var stored []byte
				err := tx.QueryRow(ctx, `SELECT public_key FROM agent_epochs WHERE agent_id = $1 AND epoch = $2`, agent, int64(ann.Epoch)).Scan(&stored)
				if errors.Is(err, pgx.ErrNoRows) {
					return fmt.Errorf("epoch %d does not follow a stored epoch", ann.Epoch)
				}
				if err != nil {
					return err
				}
				if !ed25519.PublicKey(stored).Equal(ann.PublicKey) {
					return sigauth.ErrEquivocation
				}
				continue // another API node stored it first
			}
			if _, err := tx.Exec(ctx, `UPDATE agent_epochs SET closed_at = $3 WHERE agent_id = $1 AND epoch = $2::bigint - 1 AND closed_at IS NULL`,
				agent, int64(ann.Epoch), now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (a *AgentEpochs) Use(ctx context.Context, agent string, epoch uint64, events int, now time.Time) (sigauth.EpochInfo, uint64, error) {
	var latest int64
	var e sigauth.EpochInfo
	var ep int64
	var pub []byte
	var opened, closed *time.Time
	err := a.s.Pool.QueryRow(ctx, `
		UPDATE agent_epochs SET opened_at = COALESCE(opened_at, $3), events = events + $4
		WHERE agent_id = $1 AND epoch = $2
		RETURNING `+epochCols+`, (SELECT max(epoch) FROM agent_epochs WHERE agent_id = $1)`,
		agent, int64(epoch), now, events).Scan(&ep, &pub, &opened, &closed, &e.Events, &latest)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, 0, fmt.Errorf("epoch %d of %q is not stored", epoch, agent)
	}
	if err != nil {
		return e, 0, err
	}
	e.Epoch, e.PublicKey = uint64(ep), pub
	if opened != nil {
		e.OpenedAt = *opened
	}
	if closed != nil {
		e.ClosedAt = *closed
	}
	return e, uint64(latest), nil
}

// AgentEpochRow is one epoch for display (no secrets exist to hide).
type AgentEpochRow struct {
	AgentID   string     `json:"agent_id"`
	Epoch     int64      `json:"epoch"`
	PublicKey string     `json:"public_key"`
	OpenedAt  *time.Time `json:"opened_at"`
	ClosedAt  *time.Time `json:"closed_at"`
	Events    int64      `json:"events"`
}

// AgentEpochList returns the newest `limit` epochs of every agent.
func (s *Store) AgentEpochList(ctx context.Context, limit int) ([]AgentEpochRow, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT agent_id, epoch, encode(public_key, 'hex'), opened_at, closed_at, events FROM (
		  SELECT *, row_number() OVER (PARTITION BY agent_id ORDER BY epoch DESC) AS rn FROM agent_epochs) t
		WHERE rn <= $1 ORDER BY agent_id, epoch DESC`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AgentEpochRow, error) {
		var e AgentEpochRow
		err := r.Scan(&e.AgentID, &e.Epoch, &e.PublicKey, &e.OpenedAt, &e.ClosedAt, &e.Events)
		return e, err
	})
}
