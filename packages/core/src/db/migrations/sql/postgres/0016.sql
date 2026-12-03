/* Migration 0016: persistent-sessions */

CREATE TABLE IF NOT EXISTS theauth_session_families (
  id                   TEXT NOT NULL PRIMARY KEY,
  user_id              TEXT NOT NULL,
  session_id           TEXT NOT NULL,
  previous_session_id  TEXT,
  generation           BIGINT NOT NULL,
  parent_generation    BIGINT NOT NULL,
  rerotated_from       BIGINT NOT NULL,
  verifier_hash        TEXT NOT NULL,
  security_stamp       TEXT NOT NULL,
  method               TEXT NOT NULL,
  auth_methods         JSONB NOT NULL,
  auth_time            BIGINT NOT NULL,
  user_agent           TEXT NOT NULL,
  ip                   TEXT NOT NULL,
  label                TEXT NOT NULL,
  created_at           BIGINT NOT NULL,
  rotated_at           BIGINT NOT NULL,
  last_used_at         BIGINT NOT NULL,
  used_at              BIGINT,
  idle_timeout_seconds BIGINT NOT NULL,
  expires_at           BIGINT NOT NULL,
  forgotten_at         BIGINT,
  revoked_at           BIGINT,
  revoke_reason        TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES theauth_users (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS theauth_session_families_user ON theauth_session_families (user_id);

CREATE INDEX IF NOT EXISTS theauth_session_families_session ON theauth_session_families (session_id);

CREATE INDEX IF NOT EXISTS theauth_session_families_previous ON theauth_session_families (previous_session_id);

CREATE INDEX IF NOT EXISTS theauth_session_families_expires ON theauth_session_families (expires_at);

CREATE TABLE IF NOT EXISTS theauth_session_family_tokens (
  family_id     TEXT NOT NULL,
  verifier_hash TEXT NOT NULL,
  generation    BIGINT NOT NULL,
  created_at    BIGINT NOT NULL,
  PRIMARY KEY (family_id, verifier_hash),
  FOREIGN KEY (family_id) REFERENCES theauth_session_families (id) ON DELETE CASCADE
);

INSERT INTO theauth_schema_migrations (id, name, checksum, applied_at) VALUES ('0016', 'persistent-sessions', 'af36dab4fe6cc6a4871dd48355ce0e0ca0e8f656bb6954afb331f966ed76e974', NOW());
