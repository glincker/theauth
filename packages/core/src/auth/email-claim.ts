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

import { and, eq, inArray, isNull } from "drizzle-orm";
import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";
import type { Database } from "../db/database.js";
import {
	agents,
	apiKeys,
	deviceCredentials,
	deviceEnrollments,
	devices,
	jwtRefreshTokens,
	oauthAccessTokens,
	oauthAuthorizationCodes,
	oidcAuthCodes,
	oidcRefreshTokens,
	oneTimeTokens,
	passkeyCredentials,
	refreshTokenFamilies,
	refreshTokens,
	sessions,
	totpRecords,
	trustedDevices,
	usernameAccounts,
	users,
} from "../db/schema.js";
import type { RevocationBus } from "../mcp/revocation-bus.js";
import { endRememberedDevices } from "../session/persistent/cascade.js";
import { vaultConnections, vaultConsents } from "../vault/schema.js";
import { normalizeEmail } from "./normalize-email.js";
import { OAUTH_LINK } from "./oauth/link-flow.js";
import { MOBILE_EXCHANGE } from "./oauth/mobile.js";
import { oauthAccounts } from "./oauth/schema.js";
import { publishUserRevocation, revokeOwnedAgents } from "./user-revocation.js";

/** The columns of the email package's table that a claim has to reset. */
const emailAccounts = sqliteTable("theauth_email_accounts", {
	userId: text("user_id").notNull(),
	passwordHash: text("password_hash").notNull(),
	emailVerified: integer("email_verified").notNull(),
	verificationToken: text("verification_token"),
	resetToken: text("reset_token"),
	updatedAt: integer("updated_at").notNull(),
});

/** The email package's record of a repeated sign-up. Read here so both stores count. */
const emailContests = sqliteTable("theauth_email_contests", {
	userId: text("user_id").notNull(),
});

const REASON = "mailbox_claimed";

export interface ClaimOptions {
	/**
	 * Keep passwords, linked providers, passkeys and sessions that exist on an
	 * unverified account when its owner first proves the mailbox. Default false.
	 * Only set this when every sign-up path of your app verifies the address
	 * before it creates credentials.
	 */
	keepUnverifiedCredentials?: boolean;
}

/** What a sweep leaves in place. */
export interface KeepOptions {
	/** Leaves the password rows, unusable, so a new password can fill them. */
	keepPasswordRows?: boolean;
	/** Leaves passwords as they are. */
	keepPasswords?: boolean;
	/** Leaves authenticator enrolment and backup codes, so sign-in still asks for them. */
	keepSecondFactors?: boolean;
}

/** What a claim needs from the instance to end access that lives outside the database. */
export interface ClaimEffects {
	revokeSessions?: (userId: string) => Promise<unknown>;
	/** Pushes the user and agent watermarks, so issued MCP access tokens stop validating. */
	revocations?: RevocationBus;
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

/** Sign-in codes and account links already in flight: redeeming one would restore access. */
async function dropPendingOAuthFlows(db: Database, userId: string): Promise<void> {
	const pending = await db
		.select({ id: oneTimeTokens.id, metadata: oneTimeTokens.metadata })
		.from(oneTimeTokens)
		.where(
			and(
				inArray(oneTimeTokens.identifier, [MOBILE_EXCHANGE, OAUTH_LINK]),
				eq(oneTimeTokens.used, false),
			),
		);
	const ids = pending.filter((row) => row.metadata?.userId === userId).map((row) => row.id);
	if (ids.length > 0) await db.delete(oneTimeTokens).where(inArray(oneTimeTokens.id, ids));
}

async function clearCredentials(
	db: Database,
	userId: string,
	{ revokeSessions, revocations }: ClaimEffects,
	{ keepPasswordRows = false, keepPasswords = false, keepSecondFactors = false }: KeepOptions = {},
): Promise<void> {
	const run = async (steps: (() => Promise<unknown>)[]) => {
		for (const step of steps) await clearIfPresent(step);
	};
	const families = db
		.select({ id: refreshTokenFamilies.id })
		.from(refreshTokenFamilies)
		.where(eq(refreshTokenFamilies.userId, userId));
	const ownedDevices = db
		.select({ id: devices.id })
		.from(devices)
		.where(eq(devices.ownerId, userId));
	const nowSeconds = () => Math.floor(Date.now() / 1000);
	const emailRow = eq(emailAccounts.userId, userId);
	// Whatever can start a new sign-in goes before the sessions.
	const passwords: (() => Promise<unknown>)[] = [
		// The row stays so the owner can set a password through the reset flow.
		() =>
			db
				.update(emailAccounts)
				.set({
					passwordHash: "cleared",
					verificationToken: null,
					resetToken: null,
					updatedAt: Date.now(),
				})
				.where(emailRow),
		() =>
			keepPasswordRows
				? db
						.update(usernameAccounts)
						.set({ passwordHash: "cleared", updatedAt: new Date() })
						.where(eq(usernameAccounts.userId, userId))
				: db.delete(usernameAccounts).where(eq(usernameAccounts.userId, userId)),
	];
	const logins: (() => Promise<unknown>)[] = [
		...(keepPasswords ? [] : passwords),
		() => db.delete(oauthAccounts).where(eq(oauthAccounts.userId, userId)),
		() => db.delete(passkeyCredentials).where(eq(passkeyCredentials.userId, userId)),
		() => dropPendingOAuthFlows(db, userId),
		() => db.delete(oauthAuthorizationCodes).where(eq(oauthAuthorizationCodes.userId, userId)),
		() => db.delete(oidcAuthCodes).where(eq(oidcAuthCodes.userId, userId)),
		() => db.delete(oauthAccessTokens).where(eq(oauthAccessTokens.userId, userId)),
		() =>
			db
				.update(deviceEnrollments)
				.set({ revokedAt: nowSeconds() })
				.where(and(eq(deviceEnrollments.ownerId, userId), isNull(deviceEnrollments.revokedAt))),
	];
	const endSessions = async () => {
		// The session manager goes first: its revocation fan-out only sees rows that still exist.
		try {
			await revokeSessions?.(userId);
		} finally {
			await db.delete(sessions).where(eq(sessions.userId, userId));
		}
		await endRememberedDevices(db, userId, "mailbox_claimed");
	};
	const held: (() => Promise<unknown>)[] = [
		...(keepSecondFactors
			? []
			: [() => db.delete(totpRecords).where(eq(totpRecords.userId, userId))]),
		() => db.delete(trustedDevices).where(eq(trustedDevices.userId, userId)),
		() => db.delete(apiKeys).where(eq(apiKeys.userId, userId)),
		() => db.delete(oidcRefreshTokens).where(eq(oidcRefreshTokens.userId, userId)),
		() => db.delete(jwtRefreshTokens).where(eq(jwtRefreshTokens.userId, userId)),
		// Tokens before families: not every SQLite setup enforces the cascade.
		() => db.delete(refreshTokens).where(inArray(refreshTokens.familyId, families)),
		() => db.delete(refreshTokenFamilies).where(eq(refreshTokenFamilies.userId, userId)),
		() => db.update(agents).set({ status: "revoked" }).where(eq(agents.ownerId, userId)),
		() => db.delete(vaultConsents).where(eq(vaultConsents.userId, userId)),
		() => db.delete(vaultConnections).where(eq(vaultConnections.userId, userId)),
		() =>
			db
				.update(deviceCredentials)
				.set({ status: "revoked" })
				.where(inArray(deviceCredentials.deviceId, ownedDevices)),
		() =>
			db
				.update(devices)
				.set({ status: "revoked", statusReason: "mailbox_claimed", updatedAt: nowSeconds() })
				.where(eq(devices.ownerId, userId)),
	];
	// A request already authenticated when the claim began can write after its table was cleared,
	// so sweep twice. Not a transaction: a request slower than the whole claim can still land.
	for (let pass = 0; pass < 2; pass++) {
		await run(logins);
		await endSessions();
		await run(held);
	}
	await endSessions();
	// After the sweep, so tokens minted while it ran fall under the watermark.
	let owned: Awaited<ReturnType<typeof revokeOwnedAgents>> = [];
	await clearIfPresent(async () => {
		owned = await revokeOwnedAgents(db, userId);
	});
	await publishUserRevocation(revocations, userId, owned, REASON);
	// Last, so a claim that failed part way is not mistaken for a proven address on retry.
	await run([() => db.update(emailAccounts).set({ emailVerified: 1 }).where(emailRow)]);
}

/** True when the email package recorded a completed verification for this account. */
async function emailPackageVerified(db: Database, userId: string): Promise<boolean> {
	let verified = false;
	await clearIfPresent(async () => {
		const rows = await db
			.select({ emailVerified: emailAccounts.emailVerified })
			.from(emailAccounts)
			.where(eq(emailAccounts.userId, userId));
		verified = rows.some((row) => row.emailVerified === 1);
	});
	return verified;
}

/** True when someone has shown control of the account's mailbox, through core or the email package. */
export async function isMailboxProven(db: Database, userId: string): Promise<boolean> {
	const rows = await db
		.select({ emailVerified: users.emailVerified })
		.from(users)
		.where(eq(users.id, userId));
	if (rows[0]?.emailVerified === 1) return true;
	// The email package's flag was earned by the previous address.
	if (await isAddressChanged(db, userId)) return false;
	return emailPackageVerified(db, userId);
}

/** Mark the address verified. On a first proof, also drop credentials made before it. */
export async function claimVerifiedMailbox(
	db: Database,
	userId: string,
	options: ClaimOptions = {},
	revokeSessions?: ClaimEffects["revokeSessions"],
	revocations?: RevocationBus,
): Promise<void> {
	const row = (
		await db.select({ emailVerified: users.emailVerified }).from(users).where(eq(users.id, userId))
	)[0];
	if (!row || row.emailVerified === 1) return;

	// This account was claimed before its address moved, so nothing on it is cleared.
	if (await isAddressChanged(db, userId)) return confirmChangedAddress(db, userId);

	// A repeated sign-up with another password overrides `keepUnverifiedCredentials`.
	const contested = await isContested(db, userId);
	if (
		(contested || !options.keepUnverifiedCredentials) &&
		!(await emailPackageVerified(db, userId))
	) {
		await clearCredentials(db, userId, { revokeSessions, revocations });
	}
	await db
		.update(users)
		.set({ emailVerified: 1, updatedAt: new Date() })
		.where(eq(users.id, userId));
	if (contested) await dropContest(db, userId);
}

// A marker row in the one-time token table. Its `tokenHash` is not a SHA-256, so nothing redeems it.
// Markers are never expiry checked. The date still has to fit a 32-bit epoch column.
const MARKER_EXPIRY = new Date(Date.UTC(2038, 0, 1));

/** Host code can create tokens under any identifier, so a record also needs its purpose and hash prefix. */
async function markerIds(db: Database, identifier: string, kind: string): Promise<string[]> {
	const rows = await db
		.select({ id: oneTimeTokens.id, tokenHash: oneTimeTokens.tokenHash })
		.from(oneTimeTokens)
		.where(and(eq(oneTimeTokens.identifier, identifier), eq(oneTimeTokens.purpose, "custom")));
	return rows.filter((row) => row.tokenHash.startsWith(`${kind}:`)).map((row) => row.id);
}

async function hasMarker(db: Database, identifier: string, kind: string): Promise<boolean> {
	return (await markerIds(db, identifier, kind)).length > 0;
}

async function writeMarker(db: Database, identifier: string, kind: string): Promise<void> {
	await db.insert(oneTimeTokens).values({
		id: crypto.randomUUID(),
		tokenHash: `${kind}:${crypto.randomUUID()}`,
		purpose: "custom",
		identifier,
		metadata: null,
		used: false,
		expiresAt: MARKER_EXPIRY,
		createdAt: new Date(),
	});
}

async function dropMarker(db: Database, identifier: string, kind: string): Promise<void> {
	const ids = await markerIds(db, identifier, kind);
	if (ids.length > 0) await db.delete(oneTimeTokens).where(inArray(oneTimeTokens.id, ids));
}

const addressKey = (userId: string) => `account-readdressed:${userId}`;

/** True for an account that was proven, then moved to an address nobody has shown control of. */
async function isAddressChanged(db: Database, userId: string): Promise<boolean> {
	return hasMarker(db, addressKey(userId), "readdressed");
}

async function isEmailPackageContested(db: Database, userId: string): Promise<boolean> {
	let contested = false;
	await clearIfPresent(async () => {
		const rows = await db
			.select({ userId: emailContests.userId })
			.from(emailContests)
			.where(eq(emailContests.userId, userId));
		contested = rows.length > 0;
	});
	return contested;
}

async function dropEmailPackageContest(db: Database, userId: string): Promise<void> {
	await clearIfPresent(async () => {
		await db.delete(emailContests).where(eq(emailContests.userId, userId));
	});
}

const contestKey = (userId: string) => `account-contest:${userId}`;

async function isContested(db: Database, userId: string): Promise<boolean> {
	return (
		(await hasMarker(db, contestKey(userId), "contest")) || isEmailPackageContested(db, userId)
	);
}

async function dropContest(db: Database, userId: string): Promise<void> {
	await dropMarker(db, contestKey(userId), "contest");
	await dropEmailPackageContest(db, userId);
}

/** Core reset and verification tokens went to the current address, or an earlier one of this user. */
async function dropMailedTokens(db: Database, userId: string): Promise<void> {
	const [owner] = await db.select({ email: users.email }).from(users).where(eq(users.id, userId));
	const previous = owner ? normalizeEmail(owner.email) : undefined;
	await clearIfPresent(async () => {
		const open = await db
			.select({
				id: oneTimeTokens.id,
				identifier: oneTimeTokens.identifier,
				metadata: oneTimeTokens.metadata,
			})
			.from(oneTimeTokens)
			.where(
				and(
					inArray(oneTimeTokens.purpose, ["password-reset", "email-verify"]),
					eq(oneTimeTokens.used, false),
				),
			);
		const ids = open
			.filter((row) => row.identifier === previous || row.metadata?.userId === userId)
			.map((row) => row.id);
		if (ids.length > 0) await db.delete(oneTimeTokens).where(inArray(oneTimeTokens.id, ids));
	});
}

/**
 * Call before an administrator moves an account to another address. A proven account keeps
 * its credentials when the new address is proven. Mailed links stop working either way.
 */
export async function holdProofForNewAddress(db: Database, userId: string): Promise<void> {
	// Links already mailed went to the old address and must not work for the new one.
	await dropMailedTokens(db, userId);
	await clearIfPresent(async () => {
		await db
			.update(emailAccounts)
			.set({ verificationToken: null, resetToken: null, updatedAt: Date.now() })
			.where(eq(emailAccounts.userId, userId));
	});
	const held = await isAddressChanged(db, userId);
	if (!held && !(await isMailboxProven(db, userId))) return;
	// A record left from before the account was proven must not apply to it now.
	await dropContest(db, userId);
	if (!held) await writeMarker(db, addressKey(userId), "readdressed");
}

/**
 * Call when a token mailed to the current address is redeemed. Marks a moved account
 * verified. Does nothing for any other account.
 */
export async function confirmChangedAddress(db: Database, userId: string): Promise<void> {
	if (!(await isAddressChanged(db, userId))) return;
	await db
		.update(users)
		.set({ emailVerified: 1, updatedAt: new Date() })
		.where(eq(users.id, userId));
	await dropMarker(db, addressKey(userId), "readdressed");
}

/** True when an account without a core password still holds some other way to sign in. */
export async function hasOtherSignIn(db: Database, userId: string): Promise<boolean> {
	let found = false;
	const probes = [
		() => db.select().from(oauthAccounts).where(eq(oauthAccounts.userId, userId)),
		() => db.select().from(passkeyCredentials).where(eq(passkeyCredentials.userId, userId)),
		() => db.select().from(emailAccounts).where(eq(emailAccounts.userId, userId)),
	];
	for (const probe of probes) {
		await clearIfPresent(async () => {
			if ((await probe()).length > 0) found = true;
		});
	}
	return found;
}

/**
 * Records that somebody signed up again for an unverified address without knowing its
 * credentials. Whoever proves the mailbox later cannot be assumed to be the first caller.
 */
export async function contestUnverifiedAccount(
	db: Database,
	userId: string,
	sameCredential: boolean,
): Promise<void> {
	// Read on both outcomes, so a repeated call costs the same whether the password matched.
	const already = await isContested(db, userId);
	const moved = await isAddressChanged(db, userId);
	if (already || moved || sameCredential || (await isMailboxProven(db, userId))) return;
	await writeMarker(db, contestKey(userId), "contest");
}

/**
 * Call when a token mailed to the address is redeemed. For a contested account every
 * earlier credential is removed and the owner has to set a password. Returns true then.
 * The password row is kept, unusable, so the reset flow can fill it.
 */
export async function settleContestedAccount(
	db: Database,
	userId: string,
	effects: ClaimEffects = {},
): Promise<boolean> {
	if (!(await isContested(db, userId))) return false;
	const clear = !(await isAddressChanged(db, userId)) && !(await isMailboxProven(db, userId));
	if (clear) await clearCredentials(db, userId, effects, { keepPasswordRows: true });
	// Last, so a failed sweep is retried by the next proof.
	await dropContest(db, userId);
	return clear;
}

/**
 * Call when a mailed token is redeemed. On an address nobody had shown control of, whatever
 * `keep` does not name is removed. Returns true then.
 */
export async function settleUnprovenAccount(
	db: Database,
	userId: string,
	effects: ClaimEffects = {},
	keep: KeepOptions = { keepPasswordRows: true },
): Promise<boolean> {
	if ((await isAddressChanged(db, userId)) || (await isMailboxProven(db, userId))) return false;
	await clearCredentials(db, userId, effects, keep);
	return true;
}
