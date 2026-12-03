/* Migration 0016: persistent-sessions */

CREATE TABLE IF NOT EXISTS theauth_session_families (
  id                   VARCHAR(191) NOT NULL PRIMARY KEY,
  user_id              VARCHAR(191) NOT NULL,
  session_id           VARCHAR(191) NOT NULL,
  previous_session_id  VARCHAR(191),
  generation           BIGINT NOT NULL,
  parent_generation    BIGINT NOT NULL,
  rerotated_from       BIGINT NOT NULL,
  verifier_hash        VARCHAR(191) NOT NULL,
  security_stamp       VARCHAR(191) NOT NULL,
  method               VARCHAR(191) NOT NULL,
  auth_methods         JSON NOT NULL,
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX theauth_session_families_user ON theauth_session_families (user_id);

CREATE INDEX theauth_session_families_session ON theauth_session_families (session_id);

CREATE INDEX theauth_session_families_previous ON theauth_session_families (previous_session_id);

CREATE INDEX theauth_session_families_expires ON theauth_session_families (expires_at);

CREATE TABLE IF NOT EXISTS theauth_session_family_tokens (
  family_id     VARCHAR(191) NOT NULL,
  verifier_hash VARCHAR(191) NOT NULL,
  generation    BIGINT NOT NULL,
  created_at    BIGINT NOT NULL,
  PRIMARY KEY (family_id, verifier_hash),
  FOREIGN KEY (family_id) REFERENCES theauth_session_families (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT INTO theauth_schema_migrations (id, name, checksum, applied_at) VALUES ('0016', 'persistent-sessions', 'ad633acae7778ede7d999523c1af0e6d8d45a7fead49224a10ac98674bcb396c', UTC_TIMESTAMP(3));
