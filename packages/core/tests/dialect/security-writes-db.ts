/** Server database setup for security-writes.test.ts. */

import type { SQL } from "drizzle-orm";
import { sql } from "drizzle-orm";
import type { SQLiteTable } from "drizzle-orm/sqlite-core";
import { getTableConfig } from "drizzle-orm/sqlite-core";
import type { ClaimOptions } from "../../src/auth/email-claim.js";
import { oauthAccounts } from "../../src/auth/oauth/schema.js";
import type { Database } from "../../src/db/database.js";
import { createDatabase } from "../../src/db/database.js";
import { createTables } from "../../src/db/migrations.js";
import * as schema from "../../src/db/schema.js";
import { vaultConnections, vaultConsents } from "../../src/vault/schema.js";

export type Provider = "postgres" | "mysql";

export const CLEAR_ON_CLAIM: ClaimOptions = { clearUnverifiedCredentials: true };

const SCRATCH = "theauth_security_writes";

type Raw = { execute: (query: SQL) => Promise<unknown>; $client: { end: () => Promise<void> } };

const raw = (db: Database): Raw => db as unknown as Raw;

export async function run(db: Database, statement: string): Promise<void> {
	await raw(db).execute(sql.raw(statement));
}

export async function close(db: Database): Promise<void> {
	await raw(db).$client.end();
}

const TABLES: SQLiteTable[] = [
	schema.users,
	schema.sessions,
	schema.agents,
	schema.apiKeys,
	schema.totpRecords,
	schema.trustedDevices,
	schema.oidcClients,
	schema.oidcAuthCodes,
	schema.oidcRefreshTokens,
	schema.jwtRefreshTokens,
	schema.refreshTokenFamilies,
	schema.refreshTokens,
	schema.usernameAccounts,
	schema.passkeyCredentials,
	schema.passkeyChallenges,
	schema.oneTimeTokens,
	schema.oauthClients,
	schema.oauthAuthorizationCodes,
	oauthAccounts,
	schema.oauthAccessTokens,
	schema.phoneVerifications,
	vaultConnections,
	vaultConsents,
];

function literal(value: unknown): string {
	if (typeof value === "boolean") return value ? "1" : "0";
	if (typeof value === "number") return String(value);
	const text = typeof value === "string" ? value : JSON.stringify(value);
	return `'${text.replace(/'/g, "''")}'`;
}

/**
 * The 1.x query layer is built on the SQLite schema, so it sends epoch integers, 0/1 flags and JSON
 * text. `createTables` makes TIMESTAMPTZ columns on Postgres and does not run on MySQL, so these
 * tests build tables that accept what the queries send, with no foreign keys.
 */
function ddl(provider: Provider, table: SQLiteTable, wide: boolean): string {
	const q = provider === "postgres" ? '"' : "`";
	const { name, columns } = getTableConfig(table);
	const body = columns.map((column) => {
		const keyed = column.primary || column.isUnique;
		const hasDefault = column.default !== undefined;
		let type = wide ? "BIGINT" : "INTEGER";
		if (column.columnType.startsWith("SQLiteText")) {
			type = "TEXT";
			if (provider === "mysql" && (keyed || hasDefault)) type = "VARCHAR(191)";
		}
		const parts = [`${q}${column.name}${q}`, type];
		if (column.notNull) parts.push("NOT NULL");
		if (hasDefault) parts.push(`DEFAULT ${literal(column.default)}`);
		if (column.primary) parts.push("PRIMARY KEY");
		else if (column.isUnique) parts.push("UNIQUE");
		return parts.join(" ");
	});
	return `CREATE TABLE ${name} (${body.join(", ")})`;
}

async function createEmailAccounts(db: Database): Promise<void> {
	await run(
		db,
		"CREATE TABLE theauth_email_accounts (user_id VARCHAR(191), password_hash TEXT, email_verified INTEGER, verification_token TEXT, reset_token TEXT, updated_at BIGINT)",
	);
}

/** Run `body` as a deployment that never created the optional tables. */
export async function withoutOptionalTables(
	db: Database,
	body: () => Promise<void>,
): Promise<void> {
	const tables = ["theauth_email_accounts", "theauth_username_accounts"];
	for (const t of tables) await run(db, `ALTER TABLE ${t} RENAME TO ${t}_hidden`);
	try {
		await body();
	} finally {
		for (const t of tables) await run(db, `ALTER TABLE ${t}_hidden RENAME TO ${t}`);
	}
}

async function recreateScratch(provider: Provider, url: string, create: boolean): Promise<void> {
	const admin = await createDatabase({ provider, url });
	try {
		const force = provider === "postgres" ? " WITH (FORCE)" : "";
		await run(admin, `DROP DATABASE IF EXISTS ${SCRATCH}${force}`);
		if (create) await run(admin, `CREATE DATABASE ${SCRATCH}`);
	} finally {
		await close(admin);
	}
}

/** A fresh scratch database holding every table these tests write to. */
export async function openScratch(provider: Provider, url: string): Promise<Database> {
	await recreateScratch(provider, url, true);
	const target = new URL(url);
	target.pathname = `/${SCRATCH}`;
	const db = await createDatabase({ provider, url: target.toString() });
	// The counter table is the one `createTables` gets right on Postgres, so use the real one there.
	if (provider === "postgres") await createTables(db, provider);
	else await run(db, ddl(provider, schema.secondaryStorageEntries, true));
	for (const table of TABLES) {
		if (provider === "postgres") {
			await run(db, `DROP TABLE IF EXISTS ${getTableConfig(table).name} CASCADE`);
		}
		await run(db, ddl(provider, table, false));
	}
	await createEmailAccounts(db);
	return db;
}

export async function dropScratch(db: Database, provider: Provider, url: string): Promise<void> {
	await close(db);
	await recreateScratch(provider, url, false);
}
