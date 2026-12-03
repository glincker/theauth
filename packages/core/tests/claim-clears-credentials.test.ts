import { eq, sql } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { claimVerifiedMailbox } from "../src/auth/email-claim.js";
import {
	agents,
	apiKeys,
	jwtRefreshTokens,
	oidcRefreshTokens,
	refreshTokenFamilies,
	refreshTokens,
	sessions as sessionRows,
	totpRecords,
	trustedDevices,
	users,
} from "../src/db/schema.js";
import type { Session } from "../src/session/session.js";
import { createSessionManager } from "../src/session/session.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";

async function plant() {
	const { db } = await sessionFixture(["squatted"]);
	const revoked: Session[] = [];
	const sessions = createSessionManager(
		{ secret: TEST_SESSION_SECRET, onRevoke: (rows) => void revoked.push(...rows) },
		db,
	);
	await sessions.create("squatted");
	const now = new Date();
	const later = new Date(Date.now() + 60_000);
	const userId = "squatted";
	await db.insert(totpRecords).values({
		userId,
		secret: "S",
		enabled: true,
		backupCodes: [],
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(apiKeys).values({
		id: "k",
		userId,
		name: "n",
		keyHash: "h",
		keyPrefix: "p",
		permissions: [],
		createdAt: now,
	});
	await db.insert(oidcRefreshTokens).values({
		id: "o",
		tokenHash: "oh",
		clientId: "c",
		userId,
		scopes: "openid",
		expiresAt: later,
		createdAt: now,
	});
	await db
		.insert(jwtRefreshTokens)
		.values({ id: "j", tokenHash: "jh", userId, expiresAt: later, createdAt: now });
	await db
		.insert(refreshTokenFamilies)
		.values({ id: "f", userId, absoluteExpiresAt: later, createdAt: now });
	await db
		.insert(refreshTokens)
		.values({ id: "r", familyId: "f", tokenHash: "rh", expiresAt: later, createdAt: now });
	await db
		.insert(trustedDevices)
		.values({ id: "d", userId, fingerprint: "fp", label: "l", trustedAt: now, expiresAt: later });
	await db.insert(agents).values({
		id: "a",
		ownerId: userId,
		name: "a",
		type: "autonomous",
		tokenHash: "th",
		tokenPrefix: "tp",
		createdAt: now,
		updatedAt: now,
	});
	db.run(
		sql.raw(
			"CREATE TABLE theauth_email_accounts (user_id TEXT, password_hash TEXT, email_verified INTEGER, verification_token TEXT, reset_token TEXT, updated_at INTEGER)",
		),
	);
	db.run(
		sql.raw("INSERT INTO theauth_email_accounts VALUES ('squatted', 'salt:hash', 0, 'v', 'r', 0)"),
	);
	return { db, sessions, revoked };
}

describe("claiming an unverified mailbox with clearUnverifiedCredentials", () => {
	it("removes the other credentials planted on the account", async () => {
		const { db, sessions } = await plant();
		await claimVerifiedMailbox(db, "squatted", { clearUnverifiedCredentials: true }, (id) =>
			sessions.revokeAll(id),
		);
		for (const table of [
			totpRecords,
			apiKeys,
			oidcRefreshTokens,
			jwtRefreshTokens,
			refreshTokenFamilies,
			refreshTokens,
			trustedDevices,
			sessionRows,
		]) {
			expect(await db.select().from(table)).toHaveLength(0);
		}
		expect((await db.select().from(agents))[0]?.status).toBe("revoked");
		const account = db.all(sql.raw("SELECT * FROM theauth_email_accounts"))[0];
		expect(account).toMatchObject({
			password_hash: "cleared",
			email_verified: 1,
			verification_token: null,
			reset_token: null,
		});
	});

	it("lets the revocation fan-out see the sessions", async () => {
		const { db, sessions, revoked } = await plant();
		await claimVerifiedMailbox(db, "squatted", { clearUnverifiedCredentials: true }, (id) =>
			sessions.revokeAll(id),
		);
		expect(revoked).toHaveLength(1);
	});

	it("leaves everything alone by default", async () => {
		const { db } = await plant();
		await claimVerifiedMailbox(db, "squatted");
		expect(await db.select().from(apiKeys)).toHaveLength(1);
		const user = (await db.select().from(users).where(eq(users.id, "squatted")))[0];
		expect(user?.emailVerified).toBe(1);
	});
});
