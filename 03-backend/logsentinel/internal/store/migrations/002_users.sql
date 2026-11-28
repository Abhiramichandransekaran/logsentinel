-- Workbench users and sessions. ADDITIVE ONLY.
-- Users are created by an administrator (no public self-registration):
-- this is a forensics tool, so who can read audit logs is itself controlled.
CREATE TABLE IF NOT EXISTS users (
  username      TEXT PRIMARY KEY,
  display_name  TEXT        NOT NULL,
  password_hash TEXT        NOT NULL,           -- bcrypt, cost 12
  role          TEXT        NOT NULL CHECK (role IN ('analyst','auditor','admin')),
  disabled      BOOLEAN     NOT NULL DEFAULT false,
  created_by    TEXT        NOT NULL DEFAULT 'system',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_login_at TIMESTAMPTZ
);

-- Server-side sessions so they can be revoked. Only a SHA-256 of the
-- session token is stored; the token itself lives in an HttpOnly cookie.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  username   TEXT        NOT NULL REFERENCES users(username) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  ip         TEXT,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user_idx    ON sessions (username);
CREATE INDEX IF NOT EXISTS sessions_expires_idx ON sessions (expires_at);
