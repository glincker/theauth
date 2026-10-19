/**
 * Account pre-hijacking: a mailbox proof (magic link or email code) marks the address verified,
 * and with `clearUnverifiedCredentials` it also removes what a squatter planted on an account
 * that was unverified until then.
 */
import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { createEmailOtpModule } from "../src/auth/email-otp.js";
import { createMagicLinkModule } from "../src/auth/magic-link.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { sessions, usernameAccounts, users } from "../src/db/schema.js";
import { createSessionManager } from "../src/session/session.js";

const SECRET = "test-session-secret-that-is-at-least-32-chars!!";

async function seed(emailVerified: 0 | 1) {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const now = new Date();
	await db.insert(users).values({
		id: "owner",
		email: "owner@example.com",
		emailVerified,
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(usernameAccounts).values({
		id: "ua1",
		userId: "owner",
		username: "squatter",
		passwordHash: "x",
		createdAt: now,
		updatedAt: now,
	});
	const sm = createSessionManager({ secret: SECRET }, db);
	const old = await sm.create("owner");
	return { db, sm, oldSessionId: old.session.id };
}

async function state(db: Awaited<ReturnType<typeof seed>>["db"], oldSessionId: string) {
	const [user] = await db.select().from(users).where(eq(users.id, "owner"));
	const accounts = await db
		.select()
		.from(usernameAccounts)
		.where(eq(usernameAccounts.userId, "owner"));
	const old = await db.select().from(sessions).where(eq(sessions.id, oldSessionId));
	return { verified: user?.emailVerified, accounts: accounts.length, oldSessions: old.length };
}

describe("magic link mailbox proof", () => {
	async function redeem(
		emailVerified: 0 | 1,
		extra: { clearUnverifiedCredentials?: boolean } = {},
	) {
		const { db, sm, oldSessionId } = await seed(emailVerified);
		let token = "";
		const mod = createMagicLinkModule(
			{
				appUrl: "https://app.example.com",
				sendMagicLink: async (_e, t) => {
					token = t;
				},
				...extra,
			},
			db,
			sm,
		);
		await mod.sendLink("owner@example.com");
		expect(await mod.verify(token)).not.toBeNull();
		return state(db, oldSessionId);
	}

	it("marks the address verified and keeps credentials by default", async () => {
		expect(await redeem(0)).toEqual({ verified: 1, accounts: 1, oldSessions: 1 });
	});

	it("clears credentials planted before the proof when asked to", async () => {
		expect(await redeem(0, { clearUnverifiedCredentials: true })).toEqual({
			verified: 1,
			accounts: 0,
			oldSessions: 0,
		});
	});

	it("leaves an already verified account alone", async () => {
		expect(await redeem(1, { clearUnverifiedCredentials: true })).toEqual({
			verified: 1,
			accounts: 1,
			oldSessions: 1,
		});
	});
});

describe("email code mailbox proof", () => {
	async function redeem(
		emailVerified: 0 | 1,
		extra: { clearUnverifiedCredentials?: boolean } = {},
	) {
		const { db, sm, oldSessionId } = await seed(emailVerified);
		let code = "";
		const mod = createEmailOtpModule(
			{
				sendOtp: async (_e, c) => {
					code = c;
				},
				...extra,
			},
			db,
			sm,
		);
		await mod.sendCode("owner@example.com");
		expect(await mod.verifyCode("owner@example.com", code)).not.toBeNull();
		return state(db, oldSessionId);
	}

	it("marks the address verified and keeps credentials by default", async () => {
		expect(await redeem(0)).toEqual({ verified: 1, accounts: 1, oldSessions: 1 });
	});

	it("clears credentials planted before the proof when asked to", async () => {
		expect(await redeem(0, { clearUnverifiedCredentials: true })).toEqual({
			verified: 1,
			accounts: 0,
			oldSessions: 0,
		});
	});
});
