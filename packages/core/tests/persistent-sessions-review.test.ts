/** Regression tests for persistent session edge cases. */

import { eq, sql } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { agents, sessionFamilies, usernameAccounts, users } from "../src/db/schema.js";
import type { World } from "./persistent/world.js";
import {
	call,
	createUser,
	createWorld,
	INTENT_COOKIE,
	ORIGIN,
	passwordSignIn,
	REMEMBER_COOKIE,
	SCIM_TOKEN,
	SESSION_COOKIE,
} from "./persistent/world.js";

const refresh = (world: World, cookies: Record<string, string | undefined>) =>
	call(world, "POST", "/auth/session/refresh", { cookies });

async function familyOf(world: World, token: string | undefined) {
	const id = token?.split(".")[0] ?? "";
	return (await world.db.select().from(sessionFamilies).where(eq(sessionFamilies.id, id)))[0];
}

async function signedIn(options: Parameters<typeof createWorld>[0] = {}) {
	const world = await createWorld(options);
	const alice = await createUser(world, "alice");
	const reply = await passwordSignIn(world, alice);
	expect(reply.status).toBe(200);
	return { world, alice, reply };
}

describe("refresh beside another live session", () => {
	it.each([
		["revoked", { revokedAt: 1 }],
		["forgotten", { forgottenAt: 1 }],
		["expired", { expiresAt: 1 }],
	])("refuses a %s family and clears the remember cookie", async (_name, change) => {
		const { world, alice, reply } = await signedIn();
		const other = await passwordSignIn(world, alice, {});
		const family = await familyOf(world, reply.cookies[REMEMBER_COOKIE]);
		await world.db
			.update(sessionFamilies)
			.set(change)
			.where(eq(sessionFamilies.id, family?.id ?? ""));
		const result = await refresh(world, {
			[SESSION_COOKIE]: other.cookies[SESSION_COOKIE],
			[REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE],
		});
		expect([result.status, result.code]).toEqual([401, "remember_invalid"]);
		expect(result.cleared).toContain(REMEMBER_COOKIE);
		expect(result.cleared).not.toContain(SESSION_COOKIE);
	});
});

describe("revocation paths when the families table fails", () => {
	const patch = {
		schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		Operations: [{ op: "replace", path: "active", value: false }],
	};
	const put = {
		schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
		userName: "alice@ps.example.com",
		active: false,
	};
	const scim = (method: string, body?: unknown) => async (world: World, id: string) => {
		const reply = await call(world, method, `/scim/v2/Users/${id}`, {
			body,
			headers: { authorization: `Bearer ${SCIM_TOKEN}` },
		});
		expect(reply.status).toBeLessThan(300);
	};

	it.each([
		["ban", async (w: World, id: string) => await w.instance().auth.admin?.banUser(id)],
		["scim put", scim("PUT", put)],
		["scim patch", scim("PATCH", patch)],
		["scim delete", scim("DELETE")],
	])("still revokes owned agents on %s", async (_name, run) => {
		const { world, alice, reply } = await signedIn();
		await world
			.instance()
			.auth.agent.create({ ownerId: alice.id, name: "bot", type: "autonomous", permissions: [] });
		await world.db.run(sql`ALTER TABLE theauth_session_families RENAME TO families_gone`);
		await run(world, alice.id);
		const owned = await world.db.select().from(agents);
		expect(owned.filter((a) => a.status !== "revoked")).toHaveLength(0);
		const refused = await refresh(world, { [REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE] });
		expect(refused.status).not.toBe(200);
	});

	it("finishes a forced password change and keeps refresh closed", async () => {
		const actions: string[] = [];
		const { world, alice, reply } = await signedIn({
			config: { admin: { onAdminAction: (entry) => void actions.push(entry.action) } },
		});
		await world.db.run(sql`ALTER TABLE theauth_session_families RENAME TO families_gone`);
		await world.instance().auth.admin?.forcePasswordReset(alice.id);
		expect(actions).toContain("force_password_reset");
		await world.db.run(sql`ALTER TABLE families_gone RENAME TO theauth_session_families`);
		const refused = await refresh(world, { [REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE] });
		expect(refused.status).not.toBe(200);
	});

	it("keeps the live session when a forced password change ends the devices", async () => {
		const { world, alice, reply } = await signedIn();
		await world.instance().auth.admin?.forcePasswordReset(alice.id);
		expect((await familyOf(world, reply.cookies[REMEMBER_COOKIE]))?.revokedAt).toBeTruthy();
		const token = reply.cookies[SESSION_COOKIE] ?? "";
		expect(await world.instance().auth.auth.session?.validate(token)).not.toBeNull();
	});

	it("keeps a user banned when their devices cannot be ended on unban", async () => {
		const { world, alice } = await signedIn();
		const admin = world.instance().auth.admin;
		await admin?.banUser(alice.id);
		await world.db.run(sql`ALTER TABLE theauth_session_families RENAME TO families_gone`);
		await expect(admin?.unbanUser(alice.id)).rejects.toThrow();
		expect((await passwordSignIn(world, alice)).status).not.toBe(200);
	});
});

describe("password rehash on sign-in", () => {
	it("leaves the user's other devices able to refresh", async () => {
		const emailPassword = {
			requireVerification: false,
			pbkdf2Iterations: 1000,
			lockout: false,
		} as const;
		const config = { emailPassword: { ...emailPassword, pbkdf2Iterations: 1000 }, baseUrl: ORIGIN };
		const { world, alice, reply } = await signedIn({ config });
		const hash = async () => (await world.db.select().from(usernameAccounts))[0]?.passwordHash;
		const before = await hash();
		config.emailPassword.pbkdf2Iterations = 2000;
		await world.start("default");
		expect((await passwordSignIn(world, alice)).status).toBe(200);
		expect(await hash()).not.toBe(before);
		const result = await refresh(world, { [REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE] });
		expect([result.status, result.code]).toEqual([200, ""]);
	});
});

describe("session lifetime against the idle timeout", () => {
	it.each([
		7_200_000, 3_600_000,
	])("refuses to boot with idleTimeoutMs %i", async (idleTimeoutMs) => {
		const scenario = { sessionTtl: 7200 };
		await expect(createWorld({ scenario, persistent: { idleTimeoutMs } })).rejects.toThrow(
			/idleTimeoutMs/,
		);
	});
});

describe("remember intent cookie", () => {
	const options = (world: World, body: object, intent?: string) =>
		call(world, "POST", "/auth/passkey/authenticate/options", {
			body,
			cookies: { [INTENT_COOKIE]: intent },
		});

	async function oauthStart(world: World, query: string) {
		const start = await call(world, "GET", `/auth/oauth/authorize/mock${query}`);
		const state = new URL(start.headers.get("location") ?? "").searchParams.get("state");
		return { state, intent: start.cookies[INTENT_COOKIE] };
	}

	const callback = (world: World, state: string | null, intent: string | undefined) =>
		call(world, "GET", `/auth/oauth/callback/mock?code=c&state=${state}`, {
			cookies: { [INTENT_COOKIE]: intent, [`theauth_oauth_state_${state}`]: "1" },
		});

	it("does not remember a later sign-in that did not ask", async () => {
		const { world, alice } = await signedIn();
		const { intent } = await oauthStart(world, "?remember=1");
		const later = await passwordSignIn(world, alice, {}, { [INTENT_COOKIE]: intent });
		expect(later.cookies[REMEMBER_COOKIE]).toBeUndefined();
		expect(later.cleared).toContain(INTENT_COOKIE);
	});

	it("is cleared by a flow start that did not ask", async () => {
		const { world } = await signedIn();
		const first = await options(world, { remember: true });
		const next = await options(world, {}, first.cookies[INTENT_COOKIE]);
		expect(next.cleared).toContain(INTENT_COOKIE);
	});

	it("is not set by a GET that starts no flow", async () => {
		const { world } = await signedIn();
		const read = await call(world, "GET", "/auth/oauth/providers?remember=1");
		expect(read.cookies[INTENT_COOKIE]).toBeUndefined();
	});

	it("only applies to the OAuth state it was set for", async () => {
		const { world, alice } = await signedIn();
		world.oauthEmail.current = alice.email;
		await world.db.update(users).set({ emailVerified: 1 });
		const planted = await oauthStart(world, "?remember=1");
		const other = await oauthStart(world, "");
		const crossed = await callback(world, other.state, planted.intent);
		expect(crossed.status).toBe(302);
		expect(crossed.cookies[REMEMBER_COOKIE]).toBeUndefined();
		const own = await oauthStart(world, "?remember=1");
		const matched = await callback(world, own.state, own.intent);
		expect(matched.cookies[REMEMBER_COOKIE]).toBeTruthy();
	});
});
