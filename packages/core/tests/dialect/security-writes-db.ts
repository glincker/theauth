/** Server database setup for security-writes.test.ts. */

import type { SQL } from "drizzle-orm";
import { sql } from "drizzle-orm";
import type { ClaimOptions } from "../../src/auth/email-claim.js";
import type { Database } from "../../src/db/database.js";
import { createDatabase } from "../../src/db/database.js";
import { runMigrations } from "../../src/db/migrate/index.js";

export type Provider = "postgres" | "mysql";

/** This line clears unverified credentials by default. */
export const CLEAR_ON_CLAIM: ClaimOptions = {};

const SCRATCH = "theauth_security_writes";

type Raw = { execute: (query: SQL) => Promise<unknown>; $client: { end: () => Promise<void> } };

const raw = (db: Database): Raw => db as unknown as Raw;

export async function run(db: Database, statement: string): Promise<void> {
	await raw(db).execute(sql.raw(statement));
}

export async function close(db: Database): Promise<void> {
	await raw(db).$client.end();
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

const open = (provider: Provider, url: string): Promise<Database> =>
	createDatabase({ provider, url, ...(provider === "mysql" ? { experimental: true } : {}) });

async function recreateScratch(provider: Provider, url: string, create: boolean): Promise<void> {
	const admin = await open(provider, url);
	try {
		const force = provider === "postgres" ? " WITH (FORCE)" : "";
		await run(admin, `DROP DATABASE IF EXISTS ${SCRATCH}${force}`);
		const collation = provider === "mysql" ? " CHARACTER SET utf8mb4 COLLATE utf8mb4_bin" : "";
		if (create) await run(admin, `CREATE DATABASE ${SCRATCH}${collation}`);
	} finally {
		await close(admin);
	}
}

/** A fresh migrated scratch database, plus the table the email package would add. */
export async function openScratch(provider: Provider, url: string): Promise<Database> {
	await recreateScratch(provider, url, true);
	const target = new URL(url);
	target.pathname = `/${SCRATCH}`;
	const db = await open(provider, target.toString());
	await runMigrations(db, provider);
	await createEmailAccounts(db);
	return db;
}

export async function dropScratch(db: Database, provider: Provider, url: string): Promise<void> {
	await close(db);
	await recreateScratch(provider, url, false);
}
