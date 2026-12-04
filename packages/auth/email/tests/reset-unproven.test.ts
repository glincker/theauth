/** A reset on an address never verified here removes core credentials as well. */
import { describe, expect, it } from "vitest";
import { oauthAccounts } from "../../../core/src/auth/oauth/schema.js";
import { createScimModule } from "../../../core/src/auth/scim.js";
import { createDatabase } from "../../../core/src/db/database.js";
import { createTables } from "../../../core/src/db/migrations.js";
import { passkeyCredentials } from "../../../core/src/db/schema.js";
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
	const verify = () => auth.verifyEmail(verifications[0] ?? "");
	const requestReset = async (email = EMAIL) => {
		await auth.requestReset(email);
		return resets.at(-1) ?? "";
	};
	const core = async () => ({
		passkeys: (await db.select().from(passkeyCredentials)).length,
		links: (await db.select().from(oauthAccounts)).length,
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
	return { auth, verify, requestReset, core, sessionAlive, rename };
}

describe("reset through the email package", () => {
	it("removes core credentials on a never verified address and verifies it", async () => {
		const t = await setup();
		await t.auth.resetPassword(await t.requestReset(), CHOSEN);
		expect(await t.core()).toEqual({ passkeys: 0, links: 0 });
		expect(t.sessionAlive()).toBe(false);
		await expect(t.auth.signIn({ email: EMAIL, password: CHOSEN })).resolves.toMatchObject({
			user: { emailVerified: true },
		});
	});

	it("keeps core credentials on a verified address", async () => {
		const t = await setup();
		await t.verify();
		await t.auth.resetPassword(await t.requestReset(), CHOSEN);
		expect(await t.core()).toEqual({ passkeys: 1, links: 1 });
	});

	it("keeps the password and core credentials on a verification link", async () => {
		const t = await setup();
		await expect(t.verify()).resolves.toEqual({ verified: true });
		expect(await t.core()).toEqual({ passkeys: 1, links: 1 });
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
