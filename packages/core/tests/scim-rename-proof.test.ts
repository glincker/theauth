/** A SCIM rename holds back proof of the new address without treating the account as unclaimed. */
import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { isMailboxProven } from "../src/auth/email-claim.js";
import { createEmailOtpModule } from "../src/auth/email-otp.js";
import { createMagicLinkModule } from "../src/auth/magic-link.js";
import { createScimModule } from "../src/auth/scim.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { sessions, usernameAccounts, users } from "../src/db/schema.js";
import { createSessionManager } from "../src/session/session.js";

const BEARER = "test-scim-token-secret";
const SECRET = "test-session-secret-that-is-at-least-32-chars!!";
const NEXT = "new@example.com";
// Every claim in this file runs with credential clearing in force.
const CLEARING = { clearUnverifiedCredentials: true };

async function setup(emailVerified: 0 | 1) {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const now = new Date();
	await db.insert(users).values({
		id: "u1",
		email: "old@example.com",
		emailVerified,
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(usernameAccounts).values({
		id: "ua1",
		userId: "u1",
		username: "enterprise",
		passwordHash: "x",
		createdAt: now,
		updatedAt: now,
	});
	const sm = createSessionManager({ secret: SECRET }, db);
	await sm.create("u1");
	const scim = createScimModule({ bearerToken: BEARER }, db);
	const send = (method: string, body: unknown) =>
		scim.handleRequest(
			new Request("https://api.example.com/scim/v2/Users/u1", {
				method,
				headers: {
					"content-type": "application/scim+json",
					authorization: `Bearer ${BEARER}`,
				},
				body: JSON.stringify(body),
			}),
		);
	const rename = {
		put: (email: string) =>
			send("PUT", { userName: email, emails: [{ value: email, primary: true }] }),
		patch: (email: string) =>
			send("PATCH", {
				schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				Operations: [{ op: "replace", path: 'emails[type eq "work"].value', value: email }],
			}),
	};

	async function magicLink(email: string) {
		let token = "";
		const mod = createMagicLinkModule(
			{
				appUrl: "https://app.example.com",
				sendMagicLink: async (_e, t) => {
					token = t;
				},
				...CLEARING,
			},
			db,
			sm,
		);
		await mod.sendLink(email);
		expect(await mod.verify(token)).not.toBeNull();
	}

	async function emailCode(email: string) {
		let code = "";
		const mod = createEmailOtpModule(
			{
				sendOtp: async (_e, c) => {
					code = c;
				},
				...CLEARING,
			},
			db,
			sm,
		);
		await mod.sendCode(email);
		expect(await mod.verifyCode(email, code)).not.toBeNull();
	}

	const state = async () => ({
		verified: (await db.select().from(users).where(eq(users.id, "u1")))[0]?.emailVerified,
		accounts: (await db.select().from(usernameAccounts)).length,
		sessions: (await db.select().from(sessions)).length,
		proven: await isMailboxProven(db, "u1"),
	});

	return { db, rename, magicLink, emailCode, state };
}

describe("proof after a SCIM rename", () => {
	for (const method of ["put", "patch"] as const) {
		for (const proof of ["magicLink", "emailCode"] as const) {
			it(`${method} then ${proof} keeps credentials and proves the new address`, async () => {
				const t = await setup(1);
				expect((await t.rename[method](NEXT))?.status).toBe(200);
				expect(await t.state()).toMatchObject({ verified: 0, proven: false });
				await t[proof](NEXT);
				const after = await t.state();
				expect(after).toMatchObject({ verified: 1, accounts: 1, proven: true });
				// The earlier session survives beside the one the proof opened.
				expect(after.sessions).toBe(2);
			});
		}
	}

	it("keeps credentials after two renames in a row", async () => {
		const t = await setup(1);
		await t.rename.put("middle@example.com");
		await t.rename.put(NEXT);
		expect(await t.state()).toMatchObject({ proven: false });
		await t.magicLink(NEXT);
		expect(await t.state()).toMatchObject({ accounts: 1, sessions: 2, proven: true });
	});

	it("still clears an account that nobody had proven before the rename", async () => {
		const t = await setup(0);
		await t.rename.put(NEXT);
		await t.magicLink(NEXT);
		expect(await t.state()).toMatchObject({ accounts: 0, sessions: 1, proven: true });
	});
});
