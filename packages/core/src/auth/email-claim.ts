/**
 * Mailbox proof for an existing account.
 *
 * A magic link or an email code proves the caller controls the mailbox. When the
 * account row already existed with an unverified address, someone else may have
 * registered it first (account pre-hijacking): they know the password, or have a
 * login through a weak provider, or hold an open session. Claiming the account
 * for the real owner means removing everything the squatter could have planted
 * before the address was proven.
 */

import { eq, inArray } from "drizzle-orm";
import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";
import type { Database } from "../db/database.js";
import {
	agents,
	apiKeys,
	jwtRefreshTokens,
	oidcAuthCodes,
	oidcRefreshTokens,
	passkeyCredentials,
	refreshTokenFamilies,
	refreshTokens,
	sessions,
	totpRecords,
	trustedDevices,
	usernameAccounts,
	users,
} from "../db/schema.js";
import { oauthAccounts } from "./oauth/schema.js";

/** The columns of the email package's table that a claim has to reset. */
const emailAccounts = sqliteTable("theauth_email_accounts", {
	userId: text("user_id").notNull(),
	passwordHash: text("password_hash").notNull(),
	emailVerified: integer("email_verified").notNull(),
	verificationToken: text("verification_token"),
	resetToken: text("reset_token"),
	updatedAt: integer("updated_at").notNull(),
});

export interface ClaimOptions {
	/**
	 * When the owner first proves the mailbox of an account that was unverified until
	 * then, remove the passwords, linked providers, passkeys, second factor, API keys,
	 * refresh tokens, trusted devices and sessions on it, and revoke its agents. Access
	 * tokens already issued by the OIDC or MCP servers are not covered. Default false, because deleting credentials in a patch release would surprise
	 * apps whose users sign up unverified and use a password. Turn it on when your app
	 * has any path that creates credentials before the address is verified.
	 */
	clearUnverifiedCredentials?: boolean;
}

/** True for the "table was never created" error of any dialect, which means the feature is off. */
function isMissingTable(error: unknown): boolean {
	for (let e: unknown = error, depth = 0; e && depth < 4; depth++) {
		const err = e as { message?: unknown; code?: unknown; errno?: unknown; cause?: unknown };
		const message = typeof err.message === "string" ? err.message : "";
		if (
			/no such table/i.test(message) ||
			/relation ".*" does not exist/i.test(message) ||
			/table '.*' doesn't exist/i.test(message) ||
			err.code === "42P01" ||
			err.code === "ER_NO_SUCH_TABLE" ||
			err.errno === 1146
		) {
			return true;
		}
		e = err.cause;
	}
	return false;
}

/** Run one credential delete. A feature whose table does not exist has nothing to clear, anything else still throws. */
async function clearIfPresent(run: () => Promise<unknown>): Promise<void> {
	try {
		await run();
	} catch (error) {
		if (!isMissingTable(error)) throw error;
	}
}

async function clearCredentials(
	db: Database,
	userId: string,
	revokeSessions?: (userId: string) => Promise<unknown>,
): Promise<void> {
	// The session manager goes first: its revocation fan-out only sees rows that still exist.
	try {
		await revokeSessions?.(userId);
	} finally {
		await db.delete(sessions).where(eq(sessions.userId, userId));
	}
	const families = db
		.select({ id: refreshTokenFamilies.id })
		.from(refreshTokenFamilies)
		.where(eq(refreshTokenFamilies.userId, userId));
	const deletes: (() => Promise<unknown>)[] = [
		() => db.delete(usernameAccounts).where(eq(usernameAccounts.userId, userId)),
		() => db.delete(oauthAccounts).where(eq(oauthAccounts.userId, userId)),
		() => db.delete(passkeyCredentials).where(eq(passkeyCredentials.userId, userId)),
		() => db.delete(totpRecords).where(eq(totpRecords.userId, userId)),
		() => db.delete(trustedDevices).where(eq(trustedDevices.userId, userId)),
		() => db.delete(apiKeys).where(eq(apiKeys.userId, userId)),
		() => db.delete(oidcAuthCodes).where(eq(oidcAuthCodes.userId, userId)),
		() => db.delete(oidcRefreshTokens).where(eq(oidcRefreshTokens.userId, userId)),
		() => db.delete(jwtRefreshTokens).where(eq(jwtRefreshTokens.userId, userId)),
		// Tokens before families: not every SQLite setup enforces the cascade.
		() => db.delete(refreshTokens).where(inArray(refreshTokens.familyId, families)),
		() => db.delete(refreshTokenFamilies).where(eq(refreshTokenFamilies.userId, userId)),
		() => db.update(agents).set({ status: "revoked" }).where(eq(agents.ownerId, userId)),
		// The row stays so the owner can set a password through the reset flow.
		() =>
			db
				.update(emailAccounts)
				.set({
					passwordHash: "cleared",
					emailVerified: 1,
					verificationToken: null,
					resetToken: null,
					updatedAt: Date.now(),
				})
				.where(eq(emailAccounts.userId, userId)),
	];
	for (const run of deletes) await clearIfPresent(run);
}

/** Mark the address verified. On a first proof, also drop credentials made before it. */
export async function claimVerifiedMailbox(
	db: Database,
	userId: string,
	options: ClaimOptions = {},
	revokeSessions?: (userId: string) => Promise<unknown>,
): Promise<void> {
	const row = (
		await db.select({ emailVerified: users.emailVerified }).from(users).where(eq(users.id, userId))
	)[0];
	if (!row || row.emailVerified === 1) return;

	if (options.clearUnverifiedCredentials) await clearCredentials(db, userId, revokeSessions);
	await db
		.update(users)
		.set({ emailVerified: 1, updatedAt: new Date() })
		.where(eq(users.id, userId));
}
