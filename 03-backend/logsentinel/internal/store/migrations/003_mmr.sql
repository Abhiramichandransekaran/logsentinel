-- v2 Module I: the Merkle Mountain Range leaf map. Additive only.
-- One row per MMR leaf: which event it commits to, and its hash (hex).
-- Not unique on (stream_id, seq_no): the Forensics Lab reset deletes demo
-- streams and re-seeding reuses their sequence numbers; the append-only tree
-- keeps both the old and the new leaf.
CREATE TABLE IF NOT EXISTS mmr_leaves (
  leaf_index  BIGINT      PRIMARY KEY,
  stream_id   TEXT        NOT NULL,
  seq_no      BIGINT      NOT NULL,
  leaf_hash   TEXT        NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS mmr_leaves_event_idx ON mmr_leaves (stream_id, seq_no, leaf_index DESC);
