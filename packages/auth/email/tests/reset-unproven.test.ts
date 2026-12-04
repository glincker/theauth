/** A reset through the email package clears core credentials on a contested account only. */
import { describe, expect, it } from "vitest";
import { oauthAccounts } from "../../../core/src/auth/oauth/schema.js";
import { createScimModule } from "../../../core/src/auth/scim.js";
import { createDatabase } from "../../../core/src/db/database.js";
import { createTables } from "../../../core/src/db/migrations.js";
import {
	apiKeys,
	passkeyCredentials,
	totpRecords,
	trustedDevices,
} from "../../../core/src/db/schema.js";
import { queryRaw } from "../src/db-raw.js";
import { createEmailAuth } from "../src/email-auth.js";
import { ErrorCodes } from "../src/errors.js";

const EMAIL = "owner@example.com";
const NEXT = "next@example.com";
const FIRST = "FirstCaller123";
const CHOSEN = "OwnerChosen123";
const BEARER = "test-scim-token-secret";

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
			requireVerification: false,
		},
		db,
	);
	const { user, token: session } = await auth.signUp({ email: EMAIL, password: FIRST });
	const now = new Date();
	await db.insert(passkeyCredentials).values({
		id: "pk",
		userId: user.id,
		credentialId: "cred",
		publicKey: "key",
		createdAt: now,
		lastUsedAt: now,
	});
	await db.insert(oauthAccounts).values({
		id: "oa",
		userId: user.id,
		provider: "github",
		providerAccountId: "1",
		accessToken: "t",
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(apiKeys).values({
		id: "k",
		userId: user.id,
		name: "n",
		keyHash: "h",
		keyPrefix: "p",
		permissions: [],
		createdAt: now,
	});
	await db.insert(totpRecords).values({
		userId: user.id,
		secret: "S",
		enabled: true,
		backupCodes: ["code-hash"],
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(trustedDevices).values({
		id: "td",
		userId: user.id,
		fingerprint: "f",
		label: "Mac",
		trustedAt: now,
		expiresAt: new Date(now.getTime() + 60_000),
	});
	const contest = () =>
		expect(auth.signUp({ email: EMAIL, password: "SecondCaller123" })).rejects.toMatchObject({
			code: ErrorCodes.DUPLICATE_EMAIL,
		});
	const verified = async () => (await auth.getUser(user.id))?.emailVerified;
	const secondFactor = async () => ({
		backupCodes: (await db.select().from(totpRecords))[0]?.backupCodes,
		trusted: (await db.select().from(trustedDevices)).length,
	});
	const verify = () => auth.verifyEmail(verifications[0] ?? "");
	const requestReset = async (email = EMAIL) => {
		await auth.requestReset(email);
		return resets.at(-1) ?? "";
	};
	const core = async () => ({
		passkeys: (await db.select().from(passkeyCredentials)).length,
		links: (await db.select().from(oauthAccounts)).length,
		keys: (await db.select().from(apiKeys)).length,
	});
	const sessionAlive = () =>
		queryRaw(db, `SELECT id FROM theauth_sessions WHERE id = ?`, [session]).length === 1;
	const rename = async () => {
		const res = await createScimModule({ bearerToken: BEARER }, db).handleRequest(
			new Request(`https://api.example.com/scim/v2/Users/${user.id}`, {
				method: "PUT",
				headers: {
					"content-type": "application/scim+json",
					authorization: `Bearer ${BEARER}`,
				},
				body: JSON.stringify({ userName: NEXT, emails: [{ value: NEXT, primary: true }] }),
			}),
		);
		expect(res?.status).toBe(200);
	};
	return {
		auth,
		verify,
		requestReset,
		core,
		sessionAlive,
		rename,
		contest,
		verified,
		secondFactor,
	};
}

const KEPT = { passkeys: 1, links: 1, keys: 1 };
const FACTOR = { backupCodes: ["code-hash"], trusted: 1 };

describe("reset through the email package", () => {
	it("keeps core credentials and the authenticator on an uncontested account", async () => {
		const t = await setup();
		await t.auth.resetPassword(await t.requestReset(), CHOSEN);
		expect(await t.core()).toEqual(KEPT);
		expect(await t.secondFactor()).toEqual(FACTOR);
		expect(await t.verified()).toBe(false);
		await expect(t.auth.signIn({ email: EMAIL, password: CHOSEN })).resolves.toBeDefined();
	});

	it("sweeps a contested account, the authenticator included", async () => {
		const t = await setup();
		await t.contest();
		await t.auth.resetPassword(await t.requestReset(), CHOSEN);
		expect(await t.core()).toEqual({ passkeys: 0, links: 0, keys: 0 });
		expect(await t.secondFactor()).toEqual({ backupCodes: undefined, trusted: 0 });
		expect(t.sessionAlive()).toBe(false);
		await expect(t.auth.signIn({ email: EMAIL, password: CHOSEN })).resolves.toMatchObject({
			user: { emailVerified: true },
		});
	});

	it("keeps core credentials on a verified address", async () => {
		const t = await setup();
		await t.verify();
		await t.auth.resetPassword(await t.requestReset(), CHOSEN);
		expect(await t.core()).toEqual(KEPT);
		expect(await t.secondFactor()).toEqual(FACTOR);
	});

	it("keeps core credentials on a proven account that moved", async () => {
		const t = await setup();
		await t.verify();
		await t.rename();
		await t.auth.resetPassword(await t.requestReset(NEXT), CHOSEN);
		expect(await t.core()).toEqual(KEPT);
		expect(await t.secondFactor()).toEqual(FACTOR);
	});

	it("keeps the password and core credentials on a verification link", async () => {
		const t = await setup();
		await expect(t.verify()).resolves.toEqual({ verified: true });
		expect(await t.core()).toEqual(KEPT);
		await expect(t.auth.signIn({ email: EMAIL, password: FIRST })).resolves.toBeDefined();
	});

	it("voids links mailed to the old address of a never verified account that moved", async () => {
		const t = await setup();
		const oldReset = await t.requestReset();
		await t.rename();
		const invalid = { code: ErrorCodes.INVALID_TOKEN };
		await expect(t.auth.resetPassword(oldReset, CHOSEN)).rejects.toMatchObject(invalid);
		await expect(t.verify()).rejects.toMatchObject(invalid);
	});
});
