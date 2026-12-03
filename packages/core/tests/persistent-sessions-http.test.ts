/** HTTP behaviour of persistent sessions that the shared conformance scenarios do not cover. */

import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { sessionFamilies, sessions } from "../src/db/schema.js";
import { endRememberedDevices } from "../src/session/persistent/cascade.js";
import type { Reply, World } from "./persistent/world.js";
import {
	call,
	createUser,
	createWorld,
	INTENT_COOKIE,
	ORIGIN,
	passwordSignIn,
	REMEMBER_COOKIE,
	SESSION_COOKIE,
} from "./persistent/world.js";

const held = (reply: Reply) => ({
	[SESSION_COOKIE]: reply.cookies[SESSION_COOKIE],
	[REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE],
});

const refresh = (
	world: World,
	cookies: Record<string, string | undefined>,
	headers: Record<string, string> = {},
) => call(world, "POST", "/auth/session/refresh", { cookies, headers });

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

describe("persistent sessions off", () => {
	it("adds no routes, cookies or tables and keeps error bodies", async () => {
		const { world, reply } = await signedIn({ persistent: false });
		expect(Object.keys(reply.cookies)).toEqual([SESSION_COOKIE]);
		expect(world.instance().auth.persistentSessions).toBeNull();
		expect((await refresh(world, held(reply))).status).toBe(404);
		const anonymous = await call(world, "GET", "/auth/session", {
			cookies: { [REMEMBER_COOKIE]: "x" },
		});
		expect(anonymous.body).toEqual({ error: "Not authenticated" });
	});
});

describe("refresh route", () => {
	it("requires a trusted origin and never answers GET", async () => {
		const { world, reply } = await signedIn();
		const cookies = { [REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE] };
		for (const headers of [{ origin: "https://evil.example" }, { origin: "null" }] as Record<
			string,
			string
		>[]) {
			expect((await refresh(world, cookies, headers)).status).toBe(403);
		}
		const bare = new Request(`${ORIGIN}/api/theauth/auth/session/refresh`, {
			method: "POST",
			headers: { cookie: `${REMEMBER_COOKIE}=${cookies[REMEMBER_COOKIE]}` },
		});
		expect((await world.instance().handle(bare)).status).toBe(403);
		expect((await call(world, "GET", "/auth/session/refresh", { cookies })).status).toBe(404);
		expect((await familyOf(world, cookies[REMEMBER_COOKIE]))?.generation).toBe(0);
		expect((await refresh(world, cookies)).status).toBe(200);
	});

	it("never switches accounts when the request holds another live session", async () => {
		const { world, reply } = await signedIn();
		const bob = await createUser(world, "bob");
		const other = await passwordSignIn(world, bob, { remember: false });
		const result = await refresh(world, {
			[SESSION_COOKIE]: other.cookies[SESSION_COOKIE],
			[REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE],
		});
		expect([result.status, result.code]).toEqual([401, "remember_invalid"]);
		expect(result.cleared).toEqual([REMEMBER_COOKIE]);
		expect(result.cookies).toEqual({});
	});

	it("does not rotate for another live session of the same user", async () => {
		const { world, alice, reply } = await signedIn();
		const second = await passwordSignIn(world, alice, { remember: false });
		const result = await refresh(world, {
			[SESSION_COOKIE]: second.cookies[SESSION_COOKIE],
			[REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE],
		});
		expect(result.body).toMatchObject({ ok: true, rotated: false });
		expect(result.cookies).toEqual({});
		expect((await familyOf(world, reply.cookies[REMEMBER_COOKIE]))?.generation).toBe(0);
	});

	it("applies the concurrent session cap without revoking the device", async () => {
		const { world, alice, reply } = await signedIn({
			scenario: { maxSessions: 1, rejectAtCap: true },
		});
		// The device's own session ends, then another one takes the only slot.
		const family = await familyOf(world, reply.cookies[REMEMBER_COOKIE]);
		await world.db.delete(sessions).where(eq(sessions.id, family?.sessionId ?? ""));
		expect((await passwordSignIn(world, alice, { remember: false })).status).toBe(200);
		const denied = await refresh(world, { [REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE] });
		expect([denied.status, denied.code]).toEqual([403, "refresh_denied"]);
		expect(denied.cleared).toEqual([]);
		const after = await familyOf(world, reply.cookies[REMEMBER_COOKIE]);
		expect(after).toMatchObject({ generation: 0, revokedAt: null });
	});
});

describe("remember cookie", () => {
	it("replaces the device a browser still held when someone signs in again", async () => {
		const { world, reply } = await signedIn();
		const bob = await createUser(world, "bob");
		const next = await passwordSignIn(world, bob, { remember: false }, held(reply));
		expect(next.cleared).toContain(REMEMBER_COOKIE);
		expect((await familyOf(world, reply.cookies[REMEMBER_COOKIE]))?.revokedAt).not.toBeNull();
	});

	it("carries the choice in a signed intent cookie and rejects a forged one", async () => {
		const { world, alice } = await signedIn();
		const forged = await passwordSignIn(world, alice, {}, { [INTENT_COOKIE]: "9999999999.nope" });
		expect(forged.cookies[REMEMBER_COOKIE]).toBeUndefined();
		world.oauthEmail.current = alice.email;
		const start = await call(world, "GET", "/auth/oauth/authorize/mock?remember=1");
		const state = new URL(start.headers.get("location") ?? "").searchParams.get("state");
		const intent = start.cookies[INTENT_COOKIE];
		expect(intent).toBeTruthy();
		const carried = await call(world, "GET", `/auth/oauth/callback/mock?code=c&state=${state}`, {
			cookies: { [INTENT_COOKIE]: intent },
		});
		expect(carried.cookies[REMEMBER_COOKIE]).toBeTruthy();
		expect(carried.cleared).toContain(INTENT_COOKIE);
	});

	it("ignores the choice in an oversized body", async () => {
		const { world, alice } = await signedIn();
		const big = await passwordSignIn(world, alice, { remember: true, pad: "x".repeat(70_000) });
		expect(big.status).toBe(200);
		expect(big.cookies[REMEMBER_COOKIE]).toBeUndefined();
	});

	it("does not remember a session the eligible hook refuses", async () => {
		const { reply } = await signedIn({ persistent: { eligible: () => false } });
		expect(reply.cookies[REMEMBER_COOKIE]).toBeUndefined();
		expect(reply.cookies[SESSION_COOKIE]).toBeTruthy();
	});
});

describe("devices and errors", () => {
	it("answers 404 for another user's device and session_expired to a remembering client", async () => {
		const { world, reply } = await signedIn();
		const bob = await createUser(world, "bob");
		const other = await passwordSignIn(world, bob);
		const id = reply.cookies[REMEMBER_COOKIE]?.split(".")[0];
		const denied = await call(world, "DELETE", `/auth/session-families/${id}`, {
			cookies: { [SESSION_COOKIE]: other.cookies[SESSION_COOKIE] },
		});
		expect([denied.status, denied.code]).toEqual([404, "not_found"]);

		world.clock.ms += 3700_000;
		const read = await call(world, "GET", "/auth/session", { cookies: held(reply) });
		expect(read.body.code).toBe("session_expired");
		const guarded = await call(world, "GET", "/auth/trusted-devices", { cookies: held(reply) });
		expect(guarded.body.code).toBe("session_expired");
	});

	it("signs out a device whose session already died", async () => {
		const { world, reply } = await signedIn();
		world.clock.ms += 3700_000;
		const out = await call(world, "POST", "/auth/sign-out", {
			cookies: { [REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE] },
		});
		expect(out.status).toBe(200);
		expect(out.cleared).toContain(REMEMBER_COOKIE);
		expect((await familyOf(world, reply.cookies[REMEMBER_COOKIE]))?.revokedAt).not.toBeNull();
	});

	it("keeps the device when its session is rotated with `replacing`", async () => {
		const { world, reply } = await signedIn();
		const manager = world.instance().auth.auth.session;
		if (!manager) throw new Error("no session manager");
		const before = await familyOf(world, reply.cookies[REMEMBER_COOKIE]);
		if (!before) throw new Error("no family");
		const next = await manager.create(before.userId, undefined, { replacing: before.sessionId });
		await manager.revoke(before.sessionId);
		const after = await familyOf(world, reply.cookies[REMEMBER_COOKIE]);
		expect(after).toMatchObject({ sessionId: next.session.id, revokedAt: null });
		const rows = await world.db.select().from(sessions).where(eq(sessions.id, before.sessionId));
		expect(rows).toHaveLength(0);
	});
});

describe("refreshFromRequest", () => {
	it("does not rotate on a cross-site navigation", async () => {
		const { world, reply } = await signedIn();
		const devices = world.instance().auth.persistentSessions;
		if (!devices) throw new Error("disabled");
		world.clock.ms += 3700_000;
		const page = (site?: string) =>
			new Request(`${ORIGIN}/dashboard`, {
				headers: {
					cookie: `${REMEMBER_COOKIE}=${reply.cookies[REMEMBER_COOKIE]}`,
					...(site && { "sec-fetch-site": site }),
				},
			});
		const cross = await devices.refreshFromRequest(page("cross-site"));
		expect(cross.success).toBe(false);
		expect(cross.setCookies).toEqual([]);
		expect((await familyOf(world, reply.cookies[REMEMBER_COOKIE]))?.generation).toBe(0);
		const own = await devices.refreshFromRequest(page("none"));
		expect(own).toMatchObject({ success: true, data: { rotated: true } });
		expect(own.setCookies).toHaveLength(2);
	});
});

describe("erasure", () => {
	it("ends and deletes a user's devices, which hold the user agent and IP", async () => {
		const { world, alice, reply } = await signedIn();
		expect(await familyOf(world, reply.cookies[REMEMBER_COOKIE])).toBeDefined();
		await endRememberedDevices(world.db, alice.id, "user_anonymized", { erase: true });
		const rows = await world.db
			.select()
			.from(sessionFamilies)
			.where(eq(sessionFamilies.userId, alice.id));
		expect(rows).toEqual([]);
		expect(
			(await refresh(world, { [REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE] })).status,
		).toBe(401);
	});
});
