import type { Database } from "@glinr/theauth";

/** Raw DDL and DML on the underlying SQLite connection. Mirrors core's migrations.ts. */
export function execRaw(db: Database, sql: string): void {
	// biome-ignore lint/suspicious/noExplicitAny: accessing internal drizzle session for raw DDL
	const session = (db as any).session;
	if (session?.client?.exec) {
		session.client.exec(sql);
	} else {
		// biome-ignore lint/suspicious/noExplicitAny: fallback raw execution
		(db as any).run(sql);
	}
}

const UNSUPPORTED =
	"TheAuth email: this package needs a synchronous SQLite driver (sqlite or sqlite-native).";

interface ProbeStatement {
	getAsObject?: unknown;
	free?: () => void;
	all?: () => unknown;
}

type Probed = { session?: { client?: { prepare?: (sql: string) => ProbeStatement } } };

/** Postgres, MySQL and D1 cannot answer these queries, so they are refused up front. */
export function assertSyncSqlite(db: Database): void {
	const client = (db as unknown as Probed).session?.client;
	if (!client?.prepare) throw new Error(UNSUPPORTED);
	const probe = client.prepare("SELECT 1");
	if (typeof probe.getAsObject === "function") {
		probe.free?.();
		return;
	}
	const rows: unknown = probe.all?.();
	if (Array.isArray(rows)) return;
	if (rows instanceof Promise) rows.catch(() => {});
	throw new Error(UNSUPPORTED);
}

export function queryRaw(db: Database, sql: string, params: unknown[] = []): unknown[] {
	// biome-ignore lint/suspicious/noExplicitAny: accessing internal drizzle session for raw queries
	const session = (db as any).session;
	const client = session?.client;
	if (!client?.prepare) throw new Error(UNSUPPORTED);

	const stmt = client.prepare(sql);

	// sql.js statements expose getAsObject; better-sqlite3 statements do not.
	if (typeof stmt.getAsObject === "function") {
		try {
			if (params.length > 0) stmt.bind(params);
			const rows: unknown[] = [];
			while (stmt.step()) {
				rows.push(stmt.getAsObject());
			}
			return rows;
		} finally {
			if (typeof stmt.free === "function") stmt.free();
		}
	}

	if (typeof stmt.all === "function") {
		return stmt.all(...params) as unknown[];
	}

	throw new Error(UNSUPPORTED);
}

export function runRaw(db: Database, sql: string, params: unknown[] = []): void {
	// biome-ignore lint/suspicious/noExplicitAny: accessing internal drizzle session for raw mutations
	const session = (db as any).session;
	const client = session?.client;
	if (!client?.prepare) throw new Error(UNSUPPORTED);

	const stmt = client.prepare(sql);

	if (typeof stmt.getAsObject === "function") {
		try {
			if (params.length > 0) stmt.bind(params);
			stmt.step();
		} finally {
			if (typeof stmt.free === "function") stmt.free();
		}
		return;
	}

	if (typeof stmt.run === "function") {
		stmt.run(...params);
	}
}

export function initTables(db: Database): void {
	execRaw(
		db,
		`
CREATE TABLE IF NOT EXISTS theauth_email_accounts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES theauth_users(id) ON DELETE CASCADE,
  password_hash TEXT NOT NULL,
  email_verified INTEGER NOT NULL DEFAULT 0,
  verification_token TEXT,
  verification_expires INTEGER,
  reset_token TEXT,
  reset_expires INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_email_accounts_user_id
  ON theauth_email_accounts(user_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_email_accounts_verification_token
  ON theauth_email_accounts(verification_token)
  WHERE verification_token IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_email_accounts_reset_token
  ON theauth_email_accounts(reset_token)
  WHERE reset_token IS NOT NULL;

CREATE TABLE IF NOT EXISTS theauth_email_contests (
  user_id TEXT PRIMARY KEY REFERENCES theauth_users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);
`,
	);
}
