-- v2 Module II, milestone 4: checkpoint anchors. Every 1,000 MMR leaves the
-- tree root and the cross-store XOR, signed by a quorum (2f+1) of verifiers.
CREATE TABLE IF NOT EXISTS checkpoints (
  size        BIGINT      PRIMARY KEY,
  root        TEXT        NOT NULL,
  pg_xor      TEXT        NOT NULL,
  signatures  JSONB       NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
