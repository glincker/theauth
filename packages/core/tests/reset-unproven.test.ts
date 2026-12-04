/** A reset on a never verified address leaves only the new password. A verification link keeps everything. */
import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { holdProofForNewAddress, isMailboxProven } from "../src/auth/email-claim.js";
import { createEmailVerificationModule } from "../src/auth/email-verification.js";
import { createMagicLinkModule } from "../src/auth/magic-link.js";
import { oauthAccounts } from "../src/auth/oauth/schema.js";
import { createOneTimeTokenModule } from "../src/auth/one-time-token.js";
import { createPasswordResetModule } from "../src/auth/password-reset.js";
import { pbkdf2Hash, pbkdf2Verify } from "../src/crypto/web-crypto.js";
import {
	agents,
	apiKeys,
	passkeyCredentials,
	sessions,
	totpRecords,
	usernameAccounts,
	users,
} from "../src/db/schema.js";
import { createSessionManager } from "../src/session/session.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";

const EMAIL = "owner@example.com";
const CHOSEN = "OwnerChosen123";
// Magic link claims in this file run with credential clearing in force.
const CLEARING = { clearUnverifiedCredentials: true };

async function setup(emailVerified: 0 | 1) {
	const { db } = await sessionFixture(["owner"]);
	await db.update(users).set({ email: EMAIL, emailVerified }).where(eq(users.id, "owner"));
	const userId = "owner";
	const now = new Date();
	await db.insert(usernameAccounts).values({
		id: "ua",
		userId,
		username: "owner",
		passwordHash: await pbkdf2Hash("Planted12345"),
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(passkeyCredentials).values({
		id: "pk",
		userId,
		credentialId: "cred",
		publicKey: "key",
		createdAt: now,
		lastUsedAt: now,
	});
	await db.insert(oauthAccounts).values({
		id: "oa",
		userId,
		provider: "github",
		providerAccountId: "1",
		accessToken: "t",
		createdAt: now,
		updatedAt: now,
	});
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
	const sm = createSessionManager({ secret: TEST_SESSION_SECRET }, db);
	await sm.create(userId);

	const tokens = createOneTimeTokenModule({}, db);
	let mailed = "";
	const resets = createPasswordResetModule(
		{
			resetUrl: "https://app.example.com/reset",
			sendResetEmail: async (_e, token) => {
				mailed = token;
			},
			revokeSessionsOnReset: false,
		},
		db,
		sm,
		tokens,
	);
	const requestReset = async (email = EMAIL) => {
		await resets.requestReset(email);
		return mailed;
	};
	const reset = async (token: string) => {
		expect((await resets.resetPassword(token, CHOSEN)).success).toBe(true);
	};

	const state = async () => {
		const [user] = await db.select().from(users).where(eq(users.id, userId));
		const [account] = await db.select().from(usernameAccounts);
		return {
			verified: user?.emailVerified,
			passkeys: (await db.select().from(passkeyCredentials)).length,
			links: (await db.select().from(oauthAccounts)).length,
			totp: (await db.select().from(totpRecords)).length,
			keys: (await db.select().from(apiKeys)).length,
			agent: (await db.select().from(agents))[0]?.status,
			sessions: (await db.select().from(sessions)).length,
			newPassword: (await pbkdf2Verify(CHOSEN, account?.passwordHash ?? "")) === true,
			oldPassword: (await pbkdf2Verify("Planted12345", account?.passwordHash ?? "")) === true,
		};
	};

	return { db, sm, tokens, requestReset, reset, state };
}

const KEPT = { passkeys: 1, links: 1, totp: 1, keys: 1, agent: "active", sessions: 1 };
const SWEPT = { passkeys: 0, links: 0, totp: 0, keys: 0, agent: "revoked", sessions: 0 };

describe("password reset on a never verified address", () => {
	it("removes every other sign-in method and session, then sets the new password", async () => {
		const t = await setup(0);
		await t.reset(await t.requestReset());
		expect(await t.state()).toMatchObject({ ...SWEPT, verified: 1, newPassword: true });
		expect(await isMailboxProven(t.db, "owner")).toBe(true);
	});

	it("keeps the new password through a later magic link", async () => {
		const t = await setup(0);
		await t.reset(await t.requestReset());
		let token = "";
		const magic = createMagicLinkModule(
			{
				appUrl: "https://app.example.com",
				sendMagicLink: async (_e, sent) => {
					token = sent;
				},
				...CLEARING,
			},
			t.db,
			t.sm,
		);
		await magic.sendLink(EMAIL);
		expect(await magic.verify(token)).not.toBeNull();
		expect(await t.state()).toMatchObject({ newPassword: true });
	});

	it("keeps everything on a verified account", async () => {
		const t = await setup(1);
		await t.reset(await t.requestReset());
		expect(await t.state()).toMatchObject({ ...KEPT, verified: 1, newPassword: true });
	});

	it("keeps everything on a proven account that was moved to a new address", async () => {
		const t = await setup(1);
		await holdProofForNewAddress(t.db, "owner");
		await t.db.update(users).set({ emailVerified: 0 }).where(eq(users.id, "owner"));
		await t.reset(await t.requestReset());
		expect(await t.state()).toMatchObject({ ...KEPT, verified: 0, newPassword: true });
	});

	it("proves nothing with a link mailed to an address the account has left", async () => {
		const t = await setup(0);
		const token = await t.requestReset();
		await t.db.update(users).set({ email: "next@example.com" }).where(eq(users.id, "owner"));
		await t.reset(token);
		expect(await t.state()).toMatchObject({ ...KEPT, verified: 0 });
		expect(await isMailboxProven(t.db, "owner")).toBe(false);
	});
});

describe("verification link on a never verified address", () => {
	it("keeps the password and the passkey", async () => {
		const t = await setup(0);
		let token = "";
		const verification = createEmailVerificationModule(
			{
				verifyUrl: "https://app.example.com/verify",
				sendVerificationEmail: async (_e, sent) => {
					token = sent;
				},
			},
			t.db,
			t.tokens,
		);
		await verification.sendVerification("owner", EMAIL);
		expect((await verification.verify(token)).success).toBe(true);
		expect(await t.state()).toMatchObject({ ...KEPT, verified: 1, oldPassword: true });
	});
});
