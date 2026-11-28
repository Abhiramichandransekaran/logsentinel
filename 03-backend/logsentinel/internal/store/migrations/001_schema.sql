-- LogSentinel schema. Idempotent and ADDITIVE ONLY: safe to run against a
-- database where these tables were already created by hand (e.g. in pgAdmin).
-- Nothing is ever dropped or rewritten.

-- Chain heads: one row per stream, locked with SELECT ... FOR UPDATE while a
-- batch is appended so seq_no / latest_hash advance atomically.
CREATE TABLE IF NOT EXISTS streams (
  stream_id   TEXT PRIMARY KEY,
  latest_hash TEXT        NOT NULL,
  seq_no      BIGINT      NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE streams ADD COLUMN IF NOT EXISTS latest_hash TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000';
ALTER TABLE streams ADD COLUMN IF NOT EXISTS seq_no     BIGINT      NOT NULL DEFAULT 0;
ALTER TABLE streams ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE streams ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- The ledger. (stream_id, seq_no) is the chain position, (stream_id, event_id)
-- gives per-event idempotency on top of the request-level Idempotency-Key.
CREATE TABLE IF NOT EXISTS events (
  stream_id         TEXT        NOT NULL,
  seq_no            BIGINT      NOT NULL,
  event_id          TEXT        NOT NULL,
  occurred_at       TIMESTAMPTZ NOT NULL,
  actor             TEXT        NOT NULL,
  action            TEXT        NOT NULL,
  severity          TEXT        NOT NULL,
  payload           JSONB       NOT NULL,
  payload_canonical TEXT        NOT NULL,
  prev_hash         TEXT        NOT NULL,
  entry_hash        TEXT        NOT NULL,
  ingested_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (stream_id, seq_no),
  UNIQUE (stream_id, event_id)
);
ALTER TABLE events ADD COLUMN IF NOT EXISTS occurred_at       TIMESTAMPTZ;
ALTER TABLE events ADD COLUMN IF NOT EXISTS actor             TEXT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS action            TEXT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS severity          TEXT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS payload           JSONB;
ALTER TABLE events ADD COLUMN IF NOT EXISTS payload_canonical TEXT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS prev_hash         TEXT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS ingested_at       TIMESTAMPTZ NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS events_occurred_idx        ON events (occurred_at);
CREATE INDEX IF NOT EXISTS events_stream_occurred_idx ON events (stream_id, occurred_at);
CREATE INDEX IF NOT EXISTS events_actor_occurred_idx  ON events (actor, occurred_at);
CREATE INDEX IF NOT EXISTS events_ingested_idx        ON events (ingested_at DESC, stream_id, seq_no DESC);

-- Request-level idempotency. key is scoped by credential ("<key_id>:<Idempotency-Key>")
-- so two tenants can never collide. request_hash = SHA-256 of the raw body.
CREATE TABLE IF NOT EXISTS idempotency_keys (
  key          TEXT PRIMARY KEY,
  request_hash TEXT        NOT NULL,
  response     JSONB,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idempotency_created_idx ON idempotency_keys (created_at);
