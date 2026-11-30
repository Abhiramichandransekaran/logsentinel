-- v2 Module II: forward-secure agent keys. One row per (agent, epoch): the
-- epoch's Ed25519 public key, announced by the previous epoch's key (epoch 0 is
-- enrolled from the keyring). No secrets are stored. Shared by all API nodes.
CREATE TABLE IF NOT EXISTS agent_epochs (
  agent_id     TEXT        NOT NULL,
  epoch        BIGINT      NOT NULL CHECK (epoch >= 0),
  public_key   BYTEA       NOT NULL CHECK (length(public_key) = 32),
  announced_at TIMESTAMPTZ,            -- the agent's own clock, informational
  opened_at    TIMESTAMPTZ,            -- first request under this epoch
  closed_at    TIMESTAMPTZ,            -- when the next epoch was stored
  events       BIGINT      NOT NULL DEFAULT 0,
  PRIMARY KEY (agent_id, epoch)
);
