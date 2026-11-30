-- v2 Module II, milestone 3: PostgreSQL is a projection of the MMR log.
-- One row: how far the projector has applied the log's write-ahead records.
-- It advances in the same transaction as the rows it applied, so every WAL
-- record is materialized exactly once.
CREATE TABLE IF NOT EXISTS projection_state (
  id             INT         PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  wal_seq        BIGINT      NOT NULL DEFAULT 0,   -- last WAL record applied
  leaf_watermark BIGINT      NOT NULL DEFAULT 0,   -- MMR leaves materialized
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO projection_state (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
