import { MYSQL_TABLE_OPTIONS } from "../ddl/mysql.js";
import { ddlTypes } from "../ddl/types.js";
import type { Dialect, Migration } from "../migrate/types.js";

/**
 * Persistent sessions: `theauth_session_families` (one row per remembered device) and `theauth_session_family_tokens` (remember token hash history).
 *
 * Additive only. Applied only when `auth.session.persistent` is set (`requires`). Times are epoch seconds.
 */
function statements(dialect: Dialect): string[] {
	const t = ddlTypes(dialect);
	const my = t.isMysql;
	const opts = my ? ` ${MYSQL_TABLE_OPTIONS}` : "";
	const idx = (name: string, cols: string): string =>
		`CREATE INDEX ${my ? "" : "IF NOT EXISTS "}${name} ON theauth_session_families (${cols})`;
	return [
		`CREATE TABLE IF NOT EXISTS theauth_session_families (
  id                   ${t.vc} NOT NULL PRIMARY KEY,
  user_id              ${t.vc} NOT NULL,
  session_id           ${t.vc} NOT NULL,
  previous_session_id  ${t.vc},
  generation           ${t.big} NOT NULL,
  parent_generation    ${t.big} NOT NULL,
  rerotated_from       ${t.big} NOT NULL,
  verifier_hash        ${t.vc} NOT NULL,
  security_stamp       ${t.vc} NOT NULL,
  method               ${t.vc} NOT NULL,
  auth_methods         ${t.json} NOT NULL,
  auth_time            ${t.big} NOT NULL,
  user_agent           TEXT NOT NULL,
  ip                   TEXT NOT NULL,
  label                TEXT NOT NULL,
  created_at           ${t.big} NOT NULL,
  rotated_at           ${t.big} NOT NULL,
  last_used_at         ${t.big} NOT NULL,
  used_at              ${t.big},
  idle_timeout_seconds ${t.big} NOT NULL,
  expires_at           ${t.big} NOT NULL,
  forgotten_at         ${t.big},
  revoked_at           ${t.big},
  revoke_reason        TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES theauth_users (id) ON DELETE CASCADE
)${opts}`,
		idx("theauth_session_families_user", "user_id"),
		idx("theauth_session_families_session", "session_id"),
		idx("theauth_session_families_previous", "previous_session_id"),
		idx("theauth_session_families_expires", "expires_at"),
		`CREATE TABLE IF NOT EXISTS theauth_session_family_tokens (
  family_id     ${t.vc} NOT NULL,
  verifier_hash ${t.vc} NOT NULL,
  generation    ${t.big} NOT NULL,
  created_at    ${t.big} NOT NULL,
  PRIMARY KEY (family_id, verifier_hash),
  FOREIGN KEY (family_id) REFERENCES theauth_session_families (id) ON DELETE CASCADE
)${opts}`,
	];
}

export const persistentSessions: Migration = {
	id: "0016",
	name: "persistent-sessions",
	requires: ["persistentSessions"],
	up: {
		sqlite: statements("sqlite"),
		postgres: statements("postgres"),
		mysql: statements("mysql"),
	},
};
