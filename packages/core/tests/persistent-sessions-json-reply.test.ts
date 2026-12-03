/** Magic link and email code replies carry the session in JSON, and still set the remember cookie. */

import { describe, expect, it } from "vitest";
import { sessionFamilies } from "../src/db/schema.js";
import { createTheAuthHandler } from "../src/http/index.js";
import type { Instance, Reply, TestUser, World } from "./persistent/world.js";
import {
	call,
	createUser,
	createWorld,
	INTENT_COOKIE,
	passwordSignIn,
	REMEMBER_COOKIE,
	SESSION_COOKIE,
} from "./persistent/world.js";

const families = (world: World) => world.db.select().from(sessionFamilies);
const intentOf = (reply: Reply) => ({ [INTENT_COOKIE]: reply.cookies[INTENT_COOKIE] });

/** The default instance behind a handler that trusts one more origin. */
function trusting(world: World, origin: string): Instance {
	const { auth } = world.instance();
	const handle = createTheAuthHandler(auth, {
		rateLimit: false,
		trustedOrigins: [origin],
		routes: { management: false, explain: false, devices: false, mcp: false },
	});
	return { auth, handle };
}

async function setup() {
	const world = await createWorld();
	return { world, alice: await createUser(world, "alice") };
}

async function sendLink(world: World, user: TestUser, body: Record<string, unknown>) {
	const sent = await call(world, "POST", "/auth/magic-link/send", {
		body: { email: user.email, ...body },
	});
	expect(sent.status).toBe(200);
	return { sent, token: encodeURIComponent(world.mail.get(`magic:${user.email}`) ?? "") };
}

async function sendCode(world: World, user: TestUser, body: Record<string, unknown>) {
	const sent = await call(world, "POST", "/auth/email-otp/send", {
		body: { email: user.email, ...body },
	});
	expect(sent.status).toBe(200);
	return { sent, code: world.mail.get(`otp:${user.email}`) ?? "" };
}

const refresh = (world: World, remember: string | undefined) =>
	call(world, "POST", "/auth/session/refresh", { cookies: { [REMEMBER_COOKIE]: remember } });

describe("magic link verify answering in JSON", () => {
	it("sets the remember cookie when the sign-in asked for it", async () => {
		const { world, alice } = await setup();
		const { sent, token } = await sendLink(world, alice, { remember: true });
		const reply = await call(world, "GET", `/auth/magic-link/verify?token=${token}`, {
			cookies: intentOf(sent),
		});
		expect(reply.status).toBe(200);
		expect((reply.body.session as { token: string }).token).toBeTruthy();
		expect(reply.cookies[SESSION_COOKIE]).toBeUndefined();
		expect(reply.cleared).toContain(INTENT_COOKIE);
		expect((await families(world)).map((f) => f.method)).toEqual(["magic_link"]);
		expect((await refresh(world, reply.cookies[REMEMBER_COOKIE])).status).toBe(200);
	});

	it("honours an explicit choice on a verify request from the app itself", async () => {
		const { world, alice } = await setup();
		const { token } = await sendLink(world, alice, {});
		const reply = await call(world, "GET", `/auth/magic-link/verify?token=${token}&remember=1`, {
			headers: { "sec-fetch-site": "same-origin" },
		});
		expect(reply.cookies[REMEMBER_COOKIE]).toBeTruthy();
	});

	it("ignores a query choice on a request that names no source", async () => {
		const { world, alice } = await setup();
		const { token } = await sendLink(world, alice, {});
		const reply = await call(world, "GET", `/auth/magic-link/verify?token=${token}&remember=1`);
		expect(reply.status).toBe(200);
		expect(reply.cookies[REMEMBER_COOKIE]).toBeUndefined();
		expect(await families(world)).toEqual([]);
	});

	it("sets nothing without a remember choice", async () => {
		const { world, alice } = await setup();
		const { token } = await sendLink(world, alice, {});
		const reply = await call(world, "GET", `/auth/magic-link/verify?token=${token}`);
		expect(reply.status).toBe(200);
		expect(reply.cookies[REMEMBER_COOKIE]).toBeUndefined();
		expect(await families(world)).toEqual([]);
	});

	it("ignores a query choice on a cross-site request from a browser without the intent", async () => {
		const { world, alice } = await setup();
		const { token } = await sendLink(world, alice, {});
		const reply = await call(world, "GET", `/auth/magic-link/verify?token=${token}&remember=1`, {
			headers: { "sec-fetch-site": "cross-site" },
		});
		expect(reply.status).toBe(200);
		expect(reply.cookies[REMEMBER_COOKIE]).toBeUndefined();
		expect(await families(world)).toEqual([]);
	});

	it("keeps the choice of the same browser on a cross-site navigation", async () => {
		const { world, alice } = await setup();
		const { sent, token } = await sendLink(world, alice, { remember: true });
		const reply = await call(world, "GET", `/auth/magic-link/verify?token=${token}`, {
			cookies: intentOf(sent),
			headers: { "sec-fetch-site": "cross-site" },
		});
		expect(reply.cookies[REMEMBER_COOKIE]).toBeTruthy();
	});

	it("sets nothing for a rejected token", async () => {
		const { world } = await setup();
		const reply = await call(world, "GET", "/auth/magic-link/verify?token=nope&remember=1");
		expect(reply.status).toBe(401);
		expect(reply.cookies[REMEMBER_COOKIE]).toBeUndefined();
	});
});

describe("email code verify answering in JSON", () => {
	it("sets the remember cookie when the sign-in asked for it", async () => {
		const { world, alice } = await setup();
		const { sent, code } = await sendCode(world, alice, { remember: true });
		const reply = await call(world, "POST", "/auth/email-otp/verify", {
			body: { email: alice.email, code },
			cookies: intentOf(sent),
		});
		expect(reply.status).toBe(200);
		expect((await families(world)).map((f) => f.method)).toEqual(["email_code"]);
		expect((await refresh(world, reply.cookies[REMEMBER_COOKIE])).status).toBe(200);
	});

	it("replaces the device this browser remembered before", async () => {
		const { world, alice } = await setup();
		const earlier = await passwordSignIn(world, alice);
		const { code } = await sendCode(world, alice, {});
		const reply = await call(world, "POST", "/auth/email-otp/verify", {
			body: { email: alice.email, code, remember: true },
			cookies: { [REMEMBER_COOKIE]: earlier.cookies[REMEMBER_COOKIE] },
		});
		expect(reply.cookies[REMEMBER_COOKIE]).toBeTruthy();
		expect((await refresh(world, earlier.cookies[REMEMBER_COOKIE])).code).toBe("remember_invalid");
	});

	it("ends the earlier remembered device on a sign-in without remember, like other sign-ins", async () => {
		const { world, alice } = await setup();
		const earlier = await passwordSignIn(world, alice);
		const { code } = await sendCode(world, alice, {});
		const reply = await call(world, "POST", "/auth/email-otp/verify", {
			body: { email: alice.email, code },
			cookies: { [REMEMBER_COOKIE]: earlier.cookies[REMEMBER_COOKIE] },
		});
		expect(reply.cleared).toContain(REMEMBER_COOKIE);
		expect((await refresh(world, earlier.cookies[REMEMBER_COOKIE])).code).toBe("remember_invalid");
	});

	it("leaves a remembered device alone on a cross-site reply", async () => {
		const { world, alice } = await setup();
		const earlier = await passwordSignIn(world, alice);
		const { token } = await sendLink(world, alice, {});
		const reply = await call(world, "GET", `/auth/magic-link/verify?token=${token}`, {
			cookies: { [REMEMBER_COOKIE]: earlier.cookies[REMEMBER_COOKIE] },
			headers: { referer: "https://mail.example/inbox", "sec-fetch-site": "cross-site" },
		});
		expect(reply.status).toBe(200);
		expect(reply.cleared).not.toContain(REMEMBER_COOKIE);
		expect((await refresh(world, earlier.cookies[REMEMBER_COOKIE])).status).toBe(200);
	});

	it("ignores an opaque origin", async () => {
		const { world, alice } = await setup();
		const { code } = await sendCode(world, alice, {});
		const reply = await call(world, "POST", "/auth/email-otp/verify", {
			body: { email: alice.email, code, remember: true },
			headers: { origin: "null" },
		});
		expect(reply.cookies[REMEMBER_COOKIE]).toBeUndefined();
	});

	it("accepts an origin the handler was told to trust", async () => {
		const { world, alice } = await setup();
		const { code } = await sendCode(world, alice, {});
		const reply = await call(world, "POST", "/auth/email-otp/verify", {
			body: { email: alice.email, code, remember: true },
			headers: { origin: "https://app.example" },
			instance: trusting(world, "https://app.example"),
		});
		expect(reply.cookies[REMEMBER_COOKIE]).toBeTruthy();
	});

	it("ignores an untrusted origin", async () => {
		const { world, alice } = await setup();
		const { code } = await sendCode(world, alice, {});
		const reply = await call(world, "POST", "/auth/email-otp/verify", {
			body: { email: alice.email, code, remember: true },
			headers: { origin: "https://evil.example" },
		});
		expect(reply.cookies[REMEMBER_COOKIE]).toBeUndefined();
	});
});
