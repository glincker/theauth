/** Core and this package read each other's repeated sign-up and changed-address records. */
import { describe, expect, it } from "vitest";
import {
	contestUnverifiedAccount,
	isMailboxProven,
	settleContestedAccount,
} from "../../../core/src/auth/email-claim.js";
import { createMagicLinkModule } from "../../../core/src/auth/magic-link.js";
import { createScimModule } from "../../../core/src/auth/scim.js";
import { createDatabase } from "../../../core/src/db/database.js";
import { createTables } from "../../../core/src/db/migrations.js";
import { apiKeys, usernameAccounts } from "../../../core/src/db/schema.js";
import { createSessionManager } from "../../../core/src/session/session.js";
import { queryRaw } from "../src/db-raw.js";
import { createEmailAuth } from "../src/email-auth.js";
import { ErrorCodes } from "../src/errors.js";

const EMAIL = "victim@example.com";
const NEXT = "renamed@example.com";
const FIRST = "FirstCaller123";
const SECOND = "SecondCaller123";
const CHOSEN = "OwnerChosen123";
const BEARER = "test-scim-token-secret";
const SECRET = "test-session-secret-that-is-at-least-32-chars!!";

async function setup() {
	const verifications: string[] = [];
	const resets: string[] = [];
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const auth = createEmailAuth(
		{
			appUrl: "https://app.example.com",
			sendVerificationEmail: async (_email, token) => {
				verifications.push(token);
			},
			sendResetEmail: async (_email, token) => {
				resets.push(token);
			},
		},
		db,
	);
	const signUp = (password: string) => auth.signUp({ email: EMAIL, password });
	const verify = () => auth.verifyEmail(verifications[0] ?? "");
	const reset = async (email: string, password: string) => {
		await auth.requestReset(email);
		await auth.resetPassword(resets.at(-1) ?? "", password);
	};

	/** Credentials that live in core tables, planted on the account before any proof. */
	async function plant(userId: string) {
		const now = new Date();
		await db.insert(usernameAccounts).values({
			id: "ua1",
			userId,
			username: "planted",
			passwordHash: "planted",
			createdAt: now,
			updatedAt: now,
		});
		await db.insert(apiKeys).values({
			id: "key1",
			userId,
			name: "planted",
			keyHash: "h",
			keyPrefix: "p",
			permissions: [],
			createdAt: now,
		});
	}

	const core = async () => ({
		keys: (await db.select().from(apiKeys)).length,
		hash: (await db.select().from(usernameAccounts))[0]?.passwordHash,
	});

	async function magicLink(email: string, keepUnverifiedCredentials = false) {
		let token = "";
		const mod = createMagicLinkModule(
			{
				appUrl: "https://app.example.com",
				sendMagicLink: async (_e, t) => {
					token = t;
				},
				keepUnverifiedCredentials,
			},
			db,
			createSessionManager({ secret: SECRET }, db),
		);
		await mod.sendLink(email);
		expect(await mod.verify(token)).not.toBeNull();
	}

	async function rename(userId: string) {
		const res = await createScimModule({ bearerToken: BEARER }, db).handleRequest(
			new Request(`https://api.example.com/scim/v2/Users/${userId}`, {
				method: "PUT",
				headers: {
					"content-type": "application/scim+json",
					authorization: `Bearer ${BEARER}`,
				},
				body: JSON.stringify({ userName: NEXT, emails: [{ value: NEXT, primary: true }] }),
			}),
		);
		expect(res?.status).toBe(200);
	}

	const verifiedFlag = async (userId: string) => {
		const rows = queryRaw(db, `SELECT email_verified FROM theauth_users WHERE id = ?`, [userId]);
		return (rows[0] as { email_verified?: number } | undefined)?.email_verified;
	};

	return { auth, db, resets, signUp, verify, reset, plant, core, magicLink, rename, verifiedFlag };
}

describe("repeated sign-up recorded by this package", () => {
	it("clears core credentials when the verification link is redeemed", async () => {
		const t = await setup();
		const { user } = await t.signUp(FIRST);
		await t.plant(user.id);
		await t.signUp(SECOND).catch(() => undefined);
		await expect(t.verify()).resolves.toEqual({ verified: true, passwordResetRequired: true });
		expect(await t.core()).toEqual({ keys: 0, hash: "cleared" });
	});

	it("clears core credentials when a reset settles it, keeping the new password", async () => {
		const t = await setup();
		const { user } = await t.signUp(FIRST);
		await t.plant(user.id);
		await t.signUp(SECOND).catch(() => undefined);
		await t.reset(EMAIL, CHOSEN);
		expect(await t.core()).toEqual({ keys: 0, hash: "cleared" });
		await expect(t.auth.signIn({ email: EMAIL, password: CHOSEN })).resolves.toBeDefined();
	});

	it("leaves core credentials of an uncontested account on verification and reset", async () => {
		const t = await setup();
		const { user } = await t.signUp(FIRST);
		await t.plant(user.id);
		await expect(t.verify()).resolves.toEqual({ verified: true });
		await t.reset(EMAIL, CHOSEN);
		expect(await t.core()).toEqual({ keys: 1, hash: "planted" });
		expect(await t.verifiedFlag(user.id)).toBe(0);
	});
});

describe("records read across the two stores", () => {
	it("makes a core mailbox proof clear an account this package marked", async () => {
		const t = await setup();
		const { user } = await t.signUp(FIRST);
		await t.plant(user.id);
		await t.signUp(SECOND).catch(() => undefined);
		// A repeated sign-up overrides the option that keeps credentials.
		await t.magicLink(EMAIL, true);
		expect(await t.core()).toEqual({ keys: 0, hash: undefined });
		await expect(t.auth.signIn({ email: EMAIL, password: FIRST })).rejects.toMatchObject({
			code: ErrorCodes.INVALID_CREDENTIALS,
		});
	});

	it("makes a core reset settle an account this package marked", async () => {
		const t = await setup();
		const { user } = await t.signUp(FIRST);
		await t.plant(user.id);
		await t.signUp(SECOND).catch(() => undefined);
		expect(await settleContestedAccount(t.db, user.id)).toBe(true);
		expect(await t.core()).toEqual({ keys: 0, hash: "cleared" });
	});

	for (const settle of ["verification", "reset"] as const) {
		it(`settles an account only core marked on ${settle}`, async () => {
			const t = await setup();
			const { user } = await t.signUp(FIRST);
			await t.plant(user.id);
			await contestUnverifiedAccount(t.db, user.id, false);
			if (settle === "verification") {
				await expect(t.verify()).resolves.toEqual({ verified: true, passwordResetRequired: true });
				await expect(t.auth.signIn({ email: EMAIL, password: FIRST })).rejects.toMatchObject({
					code: ErrorCodes.INVALID_CREDENTIALS,
				});
			} else {
				await t.reset(EMAIL, CHOSEN);
				await expect(t.auth.signIn({ email: EMAIL, password: CHOSEN })).resolves.toBeDefined();
			}
			expect(await t.core()).toEqual({ keys: 0, hash: "cleared" });
		});
	}

	it("does not mark a moved account on a repeated core sign-up", async () => {
		const t = await setup();
		const { user } = await t.signUp(FIRST);
		await t.verify();
		await t.plant(user.id);
		await t.rename(user.id);
		await contestUnverifiedAccount(t.db, user.id, false);
		await t.magicLink(NEXT);
		expect(await t.core()).toEqual({ keys: 1, hash: "planted" });
	});
});

describe("SCIM rename of an account verified here", () => {
	async function renamed() {
		const t = await setup();
		const { user } = await t.signUp(FIRST);
		await t.verify();
		await t.plant(user.id);
		await t.auth.requestReset(EMAIL);
		const oldReset = t.resets.at(-1) ?? "";
		await t.rename(user.id);
		return { ...t, userId: user.id, oldReset };
	}

	it("holds back proof until the new address is shown, then keeps every credential", async () => {
		const t = await renamed();
		expect(await isMailboxProven(t.db, t.userId)).toBe(false);
		await t.magicLink(NEXT);
		expect(await isMailboxProven(t.db, t.userId)).toBe(true);
		expect(await t.core()).toEqual({ keys: 1, hash: "planted" });
		await expect(t.auth.signIn({ email: NEXT, password: FIRST })).resolves.toBeDefined();
	});

	it("lifts the hold when a reset mailed to the new address is redeemed", async () => {
		const t = await renamed();
		await t.reset(NEXT, CHOSEN);
		expect(await isMailboxProven(t.db, t.userId)).toBe(true);
		expect(await t.core()).toEqual({ keys: 1, hash: "planted" });
	});

	it("voids a reset link mailed to the old address", async () => {
		const t = await renamed();
		await expect(t.auth.resetPassword(t.oldReset, CHOSEN)).rejects.toMatchObject({
			code: ErrorCodes.INVALID_TOKEN,
		});
		expect(await isMailboxProven(t.db, t.userId)).toBe(false);
	});

	it("does not treat a sign-up with the new address as a reason to clear", async () => {
		const t = await renamed();
		await t.auth.signUp({ email: NEXT, password: SECOND }).catch(() => undefined);
		await t.magicLink(NEXT);
		expect(await t.core()).toEqual({ keys: 1, hash: "planted" });
	});
});

describe("drivers this package cannot query", () => {
	for (const [provider, url] of [
		["postgres", "postgres://user:pass@127.0.0.1:1/none"],
		["mysql", "mysql://user:pass@127.0.0.1:1/none"],
	] as const) {
		it(`refuses a ${provider} database with a clear error`, async () => {
			const db = await createDatabase({
				provider,
				url,
				...(provider === "mysql" ? { experimental: true } : {}),
			});
			expect(() =>
				createEmailAuth(
					{
						appUrl: "https://app.example.com",
						sendVerificationEmail: async () => {},
						sendResetEmail: async () => {},
					},
					db,
				),
			).toThrow(/synchronous SQLite/);
		});
	}

	it("refuses an asynchronous driver instead of reading nothing from it", () => {
		const binding = {
			exec: async () => ({}),
			prepare: () => ({ all: async () => ({ results: [] }) }),
		};
		const db = { session: { client: binding } } as unknown as Parameters<typeof createEmailAuth>[1];
		expect(() =>
			createEmailAuth(
				{
					appUrl: "https://app.example.com",
					sendVerificationEmail: async () => {},
					sendResetEmail: async () => {},
				},
				db,
			),
		).toThrow(/synchronous SQLite/);
	});
});
