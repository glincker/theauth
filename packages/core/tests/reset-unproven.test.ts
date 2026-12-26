/** A reset on a never verified address clears what was added before the proof. A verification link keeps it. */
import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import {
	contestUnverifiedAccount,
	holdProofForNewAddress,
	isMailboxProven,
} from "../src/auth/email-claim.js";
import { createEmailVerificationModule } from "../src/auth/email-verification.js";
import { createMagicLinkModule } from "../src/auth/magic-link.js";
import { oauthAccounts } from "../src/auth/oauth/schema.js";
import { createOneTimeTokenModule } from "../src/auth/one-time-token.js";
import { createPasswordResetModule } from "../src/auth/password-reset.js";
import { createScimModule } from "../src/auth/scim.js";
import { createSignInGate } from "../src/auth/sign-in-gate.js";
import { createTotpModule } from "../src/auth/totp.js";
import { pbkdf2Hash, pbkdf2Verify } from "../src/crypto/web-crypto.js";
import {
	agents,
	apiKeys,
	oneTimeTokens,
	passkeyCredentials,
	sessions,
	totpRecords,
	trustedDevices,
	usernameAccounts,
	users,
} from "../src/db/schema.js";
import { createSessionManager } from "../src/session/session.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";

const EMAIL = "owner@example.com";
const CHOSEN = "OwnerChosen123";
const NEXT = "next@example.com";
const BEARER = "test-scim-token-secret";

async function setup(emailVerified: 0 | 1, keepUnverifiedCredentials?: boolean) {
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
		backupCodes: ["code-hash"],
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(trustedDevices).values({
		id: "td",
		userId,
		fingerprint: "f",
		label: "Mac",
		trustedAt: now,
		expiresAt: new Date(now.getTime() + 60_000),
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
			...(keepUnverifiedCredentials !== undefined && { keepUnverifiedCredentials }),
		},
		db,
		sm,
		tokens,
	);
	const contest = () => contestUnverifiedAccount(db, userId, false);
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
			backupCodes: (await db.select().from(totpRecords))[0]?.backupCodes,
			trusted: (await db.select().from(trustedDevices)).length,
			keys: (await db.select().from(apiKeys)).length,
			agent: (await db.select().from(agents))[0]?.status,
			sessions: (await db.select().from(sessions)).length,
			newPassword: (await pbkdf2Verify(CHOSEN, account?.passwordHash ?? "")) === true,
			oldPassword: (await pbkdf2Verify("Planted12345", account?.passwordHash ?? "")) === true,
		};
	};

	const secondStep = async () =>
		(
			await createSignInGate({ db, sessionSecret: TEST_SESSION_SECRET, config: {} }).evaluate({
				userId,
				method: "password",
			})
		).action;
	const challenge = async () => {
		await db.delete(totpRecords);
		const { backupCodes } = await createTotpModule({}, db).setup(userId);
		await db.update(totpRecords).set({ enabled: true });
		const gate = createSignInGate({ db, sessionSecret: TEST_SESSION_SECRET, config: {} });
		const decision = await gate.evaluate({ userId, method: "password" });
		if (decision.action !== "two_factor_required") throw new Error(decision.action);
		return (code = backupCodes[0] ?? "") =>
			gate.completeTwoFactor({ challenge: decision.challenge, code });
	};
	const markers = async () =>
		(
			await db
				.select()
				.from(oneTimeTokens)
				.where(eq(oneTimeTokens.identifier, `account-readdressed:${userId}`))
		).length;
	const rename = async (email: string) => {
		const res = await createScimModule({ bearerToken: BEARER }, db).handleRequest(
			new Request(`https://api.example.com/scim/v2/Users/${userId}`, {
				method: "PUT",
				headers: {
					"content-type": "application/scim+json",
					authorization: `Bearer ${BEARER}`,
				},
				body: JSON.stringify({ userName: email, emails: [{ value: email, primary: true }] }),
			}),
		);
		expect(res?.status).toBe(200);
	};
	let verifyMail = "";
	const verification = createEmailVerificationModule(
		{
			verifyUrl: "https://app.example.com/verify",
			sendVerificationEmail: async (_e, sent) => {
				verifyMail = sent;
			},
		},
		db,
		tokens,
	);
	const requestVerify = async (email = EMAIL) => {
		await verification.sendVerification(userId, email);
		return verifyMail;
	};

	return {
		db,
		sm,
		tokens,
		resets,
		verification,
		requestReset,
		requestVerify,
		reset,
		state,
		secondStep,
		challenge,
		markers,
		rename,
		contest,
	};
}

const KEPT = {
	totp: 1,
	backupCodes: ["code-hash"],
	trusted: 1,
	passkeys: 1,
	links: 1,
	keys: 1,
	agent: "active",
	sessions: 1,
};
const SWEPT = {
	totp: 0,
	trusted: 0,
	passkeys: 0,
	links: 0,
	keys: 0,
	agent: "revoked",
	sessions: 0,
};

describe("password reset on a never verified address", () => {
	it("removes sign-in methods, API keys and the authenticator added before the proof", async () => {
		const t = await setup(0);
		await t.reset(await t.requestReset());
		expect(await t.state()).toMatchObject({ ...SWEPT, verified: 1, newPassword: true });
		expect(await isMailboxProven(t.db, "owner")).toBe(true);
	});

	it("keeps them when keepUnverifiedCredentials is set and the account is uncontested", async () => {
		const t = await setup(0, true);
		await t.reset(await t.requestReset());
		expect(await t.state()).toMatchObject({ ...KEPT, verified: 0, newPassword: true });
		expect(await t.secondStep()).toBe("two_factor_required");
	});

	it("sweeps a contested account, the authenticator included", async () => {
		const t = await setup(0);
		await t.contest();
		await t.reset(await t.requestReset());
		expect(await t.state()).toMatchObject({ ...SWEPT, verified: 1, newPassword: true });
		expect(await t.secondStep()).toBe("allow");
		expect(await isMailboxProven(t.db, "owner")).toBe(true);
	});

	it("keeps everything on a verified account", async () => {
		const t = await setup(1);
		await t.reset(await t.requestReset());
		expect(await t.state()).toMatchObject({ ...KEPT, verified: 1, newPassword: true });
	});

	it("refuses a two factor challenge issued before a contested sweep", async () => {
		const t = await setup(0);
		const complete = await t.challenge();
		await t.contest();
		await t.reset(await t.requestReset());
		expect(await complete()).toEqual({ ok: false, reason: "invalid_code" });
	});

	it("still asks for a valid factor on a challenge issued before a plain reset", async () => {
		const t = await setup(0, true);
		const complete = await t.challenge();
		await t.reset(await t.requestReset());
		expect(await complete("wrong-code")).toEqual({ ok: false, reason: "invalid_code" });
		expect(await complete()).toMatchObject({ ok: true, userId: "owner" });
	});

	it("keeps the new password through a later magic link", async () => {
		const t = await setup(0);
		await t.contest();
		await t.reset(await t.requestReset());
		let token = "";
		const magic = createMagicLinkModule(
			{
				appUrl: "https://app.example.com",
				sendMagicLink: async (_e, sent) => {
					token = sent;
				},
			},
			t.db,
			t.sm,
		);
		await magic.sendLink(EMAIL);
		expect(await magic.verify(token)).not.toBeNull();
		expect(await t.state()).toMatchObject({ newPassword: true });
	});

	it("keeps everything on a proven account that was moved to a new address", async () => {
		const t = await setup(0);
		await t.db.update(users).set({ emailVerified: 1 }).where(eq(users.id, "owner"));
		await holdProofForNewAddress(t.db, "owner");
		await t.db.update(users).set({ emailVerified: 0 }).where(eq(users.id, "owner"));
		await t.reset(await t.requestReset());
		expect(await t.state()).toMatchObject({ ...KEPT, verified: 1, newPassword: true });
	});

	it("proves nothing with a link mailed to an address the account has left", async () => {
		const t = await setup(0);
		await t.contest();
		const token = await t.requestReset();
		await t.db.update(users).set({ email: NEXT }).where(eq(users.id, "owner"));
		await t.reset(token);
		expect(await t.state()).toMatchObject({ ...KEPT, verified: 0 });
		expect(await isMailboxProven(t.db, "owner")).toBe(false);
	});
});

describe("mailed tokens after a SCIM rename", () => {
	for (const verified of [0, 1] as const) {
		it(`stop working, account verified ${verified}`, async () => {
			const t = await setup(verified);
			const reset = await t.requestReset();
			const verify = verified === 0 ? await t.requestVerify() : "";
			await t.rename(NEXT);
			expect((await t.resets.resetPassword(reset, CHOSEN)).success).toBe(false);
			expect((await t.state()).oldPassword).toBe(true);
			// Moving back must not revive them.
			await t.rename(EMAIL);
			expect((await t.resets.resetPassword(reset, CHOSEN)).success).toBe(false);
			if (verify) expect((await t.verification.verify(verify)).success).toBe(false);
		});
	}

	it("also voids a token of this user mailed to an even earlier address", async () => {
		const t = await setup(0);
		const token = await t.requestReset();
		await t.db.update(users).set({ email: "middle@example.com" }).where(eq(users.id, "owner"));
		await t.rename(NEXT);
		expect((await t.resets.resetPassword(token, CHOSEN)).success).toBe(false);
	});

	it("leaves another account's tokens and other purposes alone", async () => {
		const t = await setup(0);
		const invite = await t.tokens.createToken({
			purpose: "invitation",
			identifier: EMAIL,
			metadata: { userId: "owner" },
		});
		const other = await t.tokens.createToken({
			purpose: "password-reset",
			identifier: "someone@example.com",
			metadata: { userId: "someone" },
		});
		await t.rename(NEXT);
		if (!invite.success || !other.success) throw new Error("token setup failed");
		expect((await t.tokens.validateToken(invite.data.token, "invitation")).success).toBe(true);
		expect((await t.tokens.validateToken(other.data.token, "password-reset")).success).toBe(true);
	});
});

describe("proof of the new address", () => {
	it("removes the readdressed record on a verification link", async () => {
		const t = await setup(1);
		await t.rename(NEXT);
		expect(await t.markers()).toBe(1);
		expect((await t.verification.verify(await t.requestVerify(NEXT))).success).toBe(true);
		expect(await t.markers()).toBe(0);
		expect(await t.state()).toMatchObject({ verified: 1 });
	});
});

describe("host tokens that reuse a record's name", () => {
	const names = ["account-readdressed:owner", "account-contest:owner"];

	it("are not read as account records", async () => {
		const t = await setup(0);
		await t.contest();
		for (const identifier of names) {
			if (identifier === "account-contest:owner") continue;
			await t.tokens.createToken({ purpose: "custom", identifier });
		}
		// A record-shaped hash under another purpose is not a record either.
		await t.db.insert(oneTimeTokens).values({
			id: "host",
			tokenHash: "readdressed:host",
			purpose: "invitation",
			identifier: "account-readdressed:owner",
			used: false,
			expiresAt: new Date(Date.now() + 60_000),
			createdAt: new Date(),
		});
		await t.reset(await t.requestReset());
		expect(await t.state()).toMatchObject({ ...SWEPT, verified: 1 });
	});

	it("do not make an account contested", async () => {
		const t = await setup(0, true);
		await t.tokens.createToken({ purpose: "custom", identifier: "account-contest:owner" });
		await t.reset(await t.requestReset());
		expect(await t.state()).toMatchObject({ ...KEPT, verified: 0 });
	});
});

describe("verification link on a never verified address", () => {
	const ADDED = { passkeys: 0, links: 0, keys: 0, trusted: 0, sessions: 0, agent: "revoked" };

	it("keeps the password and second factor, and removes what else was added", async () => {
		const t = await setup(0);
		expect((await t.verification.verify(await t.requestVerify())).success).toBe(true);
		expect(await t.state()).toMatchObject({
			...ADDED,
			totp: 1,
			verified: 1,
			oldPassword: true,
		});
	});

	it("keeps everything when the account's own session confirms it", async () => {
		const t = await setup(0);
		const token = await t.requestVerify();
		expect((await t.verification.verify(token, { sessionUserId: "owner" })).success).toBe(true);
		expect(await t.state()).toMatchObject({ ...KEPT, verified: 1, oldPassword: true });
	});
});
