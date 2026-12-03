/* Migration 0016: persistent-sessions */

CREATE TABLE IF NOT EXISTS theauth_session_families (
  id                   TEXT NOT NULL PRIMARY KEY,
  user_id              TEXT NOT NULL,
  session_id           TEXT NOT NULL,
  generation           INTEGER NOT NULL,
  parent_generation    INTEGER NOT NULL,
  rerotated_from       INTEGER NOT NULL,
  verifier_hash        TEXT NOT NULL,
  security_stamp       TEXT NOT NULL,
  method               TEXT NOT NULL,
  auth_methods         TEXT NOT NULL,
  auth_time            INTEGER NOT NULL,
  user_agent           TEXT NOT NULL,
  ip                   TEXT NOT NULL,
  label                TEXT NOT NULL,
  created_at           INTEGER NOT NULL,
  rotated_at           INTEGER NOT NULL,
  last_used_at         INTEGER NOT NULL,
  used_at              INTEGER,
  idle_timeout_seconds INTEGER NOT NULL,
  expires_at           INTEGER NOT NULL,
  forgotten_at         INTEGER,
  revoked_at           INTEGER,
  revoke_reason        TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES theauth_users (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS theauth_session_families_user ON theauth_session_families (user_id);

CREATE INDEX IF NOT EXISTS theauth_session_families_session ON theauth_session_families (session_id);

CREATE INDEX IF NOT EXISTS theauth_session_families_expires ON theauth_session_families (expires_at);

CREATE TABLE IF NOT EXISTS theauth_session_family_tokens (
  family_id     TEXT NOT NULL,
  verifier_hash TEXT NOT NULL,
  generation    INTEGER NOT NULL,
  created_at    INTEGER NOT NULL,
  PRIMARY KEY (family_id, verifier_hash),
  FOREIGN KEY (family_id) REFERENCES theauth_session_families (id) ON DELETE CASCADE
);

INSERT INTO theauth_schema_migrations (id, name, checksum, applied_at) VALUES ('0016', 'persistent-sessions', '0346c5b4e21be9f5b0ee4a1cc40555c85b63afa04826d27708483deec833bac0', CAST(strftime('%s', 'now') AS INTEGER));
