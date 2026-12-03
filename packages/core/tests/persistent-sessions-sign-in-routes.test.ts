/** The remember choice on sign-in routes that answer with the session token in JSON. */

import { describe, expect, it } from "vitest";
import type { CallOptions, Reply, World } from "./persistent/world.js";
import {
	call,
	createUser,
	createWorld,
	INTENT_COOKIE,
	ORIGIN,
	passwordSignIn,
	REMEMBER_COOKIE,
} from "./persistent/world.js";

const PASSWORD = "module-route-pw-1";
const PHONE = "+15555550100";

async function moduleWorld() {
	const mail = new Map<string, string>();
	const world = await createWorld({
		config: {
			username: { pbkdf2Iterations: 1000, lockout: false },
			magicLink: {
				appUrl: ORIGIN,
				sendMagicLink: async (email, token) => {
					mail.set(`magic:${email}`, token);
				},
			},
			emailOtp: {
				sendOtp: async (email, code) => {
					mail.set(`otp:${email}`, code);
				},
			},
			phone: {
				sendSms: async (phoneNumber, code) => {
					mail.set(`sms:${phoneNumber}`, code);
				},
			},
		},
	});
	return { world, mail };
}

type Module = "username" | "magicLink" | "emailOtp" | "phone";

/** Calls a module's own `handleRequest`, the way a host mounts it. */
async function mounted(
	world: World,
	module: Module,
	method: string,
	path: string,
	options: CallOptions = {},
): Promise<Reply> {
	const cookie = Object.entries(options.cookies ?? {})
		.filter(([, value]) => value)
		.map(([name, value]) => `${name}=${value}`)
		.join("; ");
	const request = new Request(`${ORIGIN}${path}`, {
		method,
		headers: {
			...(method !== "GET" && { origin: ORIGIN }),
			...(options.body !== undefined && { "content-type": "application/json" }),
			...(cookie && { cookie }),
			...options.headers,
		},
		...(options.body !== undefined && { body: JSON.stringify(options.body) }),
	});
	const response = await world.instance().auth[module]?.handleRequest(request);
	if (!response) throw new Error(`${path} was not handled`);
	const reply: Reply = {
		status: response.status,
		code: "",
		body: (await response.json()) as Record<string, unknown>,
		headers: response.headers,
		cookies: {},
		cleared: [],
		raw: {},
	};
	for (const header of response.headers.getSetCookie()) {
		const pair = header.split(";", 1)[0] ?? "";
		const at = pair.indexOf("=");
		const value = pair.slice(at + 1);
		if (value) reply.cookies[pair.slice(0, at)] = value;
		else reply.cleared.push(pair.slice(0, at));
	}
	return reply;
}

const userIdOf = (reply: Reply) => (reply.body.user as { id: string }).id;

async function devicesOf(world: World, userId: string) {
	return (await world.instance().auth.persistentSessions?.list(userId)) ?? [];
}

async function usernameAccount(world: World, name: string) {
	const reply = await mounted(world, "username", "POST", "/auth/username/sign-up", {
		body: { username: name, password: PASSWORD },
	});
	expect(reply.status).toBe(201);
	return userIdOf(reply);
}

const usernameSignIn = (
	world: World,
	username: string,
	body: Record<string, unknown>,
	options: CallOptions = {},
) =>
	mounted(world, "username", "POST", "/auth/username/sign-in", {
		...options,
		body: { username, password: PASSWORD, ...body },
	});

describe("username routes", () => {
	it("remembers a sign-in that asks for it, and refresh works", async () => {
		const { world } = await moduleWorld();
		const userId = await usernameAccount(world, "ada");
		const reply = await usernameSignIn(world, "ada", { remember: true });
		expect(reply.status).toBe(200);
		expect(reply.cookies[REMEMBER_COOKIE]).toBeTruthy();
		expect((await devicesOf(world, userId)).map((d) => d.method)).toEqual(["password"]);
		const refreshed = await world.instance().auth.persistentSessions?.refresh({
			rememberToken: reply.cookies[REMEMBER_COOKIE] ?? "",
		});
		expect(refreshed?.success).toBe(true);
	});

	it("accepts rememberMe and remembers a sign-up", async () => {
		const { world } = await moduleWorld();
		const signUp = await mounted(world, "username", "POST", "/auth/username/sign-up", {
			body: { username: "grace", password: PASSWORD, remember: true },
		});
		expect(signUp.cookies[REMEMBER_COOKIE]).toBeTruthy();
		const signIn = await usernameSignIn(world, "grace", { rememberMe: true });
		expect(signIn.cookies[REMEMBER_COOKIE]).toBeTruthy();
	});

	it("sets nothing without the choice and ends the device the browser held", async () => {
		const { world } = await moduleWorld();
		const alice = await usernameAccount(world, "alice");
		await usernameAccount(world, "bob");
		const plain = await usernameSignIn(world, "alice", {});
		expect(plain.cookies).toEqual({});
		const held = await usernameSignIn(world, "alice", { remember: true });
		const next = await usernameSignIn(
			world,
			"bob",
			{ remember: false },
			{ cookies: { [REMEMBER_COOKIE]: held.cookies[REMEMBER_COOKIE] } },
		);
		expect(next.cleared).toContain(REMEMBER_COOKIE);
		expect(await devicesOf(world, alice)).toEqual([]);
	});

	it("ignores a body a cross-site form could send", async () => {
		const { world } = await moduleWorld();
		const alice = await usernameAccount(world, "alice");
		const held = await usernameSignIn(world, "alice", { remember: true });
		await usernameAccount(world, "mallory");
		const forged = await usernameSignIn(
			world,
			"mallory",
			{ remember: true },
			{
				headers: { "content-type": "text/plain", origin: "https://evil.example" },
				cookies: { [REMEMBER_COOKIE]: held.cookies[REMEMBER_COOKIE] },
			},
		);
		expect(forged.status).toBe(200);
		expect(forged.cookies).toEqual({});
		expect(forged.cleared).toEqual([]);
		expect(await devicesOf(world, alice)).toHaveLength(1);
	});
});

describe("other module routes", () => {
	it("remembers an email code sign-in", async () => {
		const { world, mail } = await moduleWorld();
		const email = "otp@ps.example.com";
		await mounted(world, "emailOtp", "POST", "/auth/otp/send", { body: { email } });
		const reply = await mounted(world, "emailOtp", "POST", "/auth/otp/verify", {
			body: { email, code: mail.get(`otp:${email}`), remember: true },
		});
		expect(reply.cookies[REMEMBER_COOKIE]).toBeTruthy();
		expect((await devicesOf(world, userIdOf(reply)))[0]?.method).toBe("email_code");
	});

	it("carries a phone choice from the send to the verify", async () => {
		const { world, mail } = await moduleWorld();
		const sent = await mounted(world, "phone", "POST", "/auth/phone/send-code", {
			body: { phoneNumber: PHONE, remember: true },
		});
		expect(sent.cookies[INTENT_COOKIE]).toBeTruthy();
		const reply = await mounted(world, "phone", "POST", "/auth/phone/verify", {
			body: { phoneNumber: PHONE, code: mail.get(`sms:${PHONE}`) },
			cookies: { [INTENT_COOKIE]: sent.cookies[INTENT_COOKIE] },
		});
		expect(reply.cookies[REMEMBER_COOKIE]).toBeTruthy();
		expect((await devicesOf(world, userIdOf(reply)))[0]?.method).toBe("phone");
	});

	it("carries a magic link choice to the opened link", async () => {
		const { world, mail } = await moduleWorld();
		const email = "link@ps.example.com";
		const sent = await mounted(world, "magicLink", "POST", "/auth/magic-link/send", {
			body: { email, remember: true },
		});
		const token = encodeURIComponent(mail.get(`magic:${email}`) ?? "");
		const reply = await mounted(
			world,
			"magicLink",
			"GET",
			`/auth/magic-link/verify?token=${token}`,
			{
				cookies: { [INTENT_COOKIE]: sent.cookies[INTENT_COOKIE] },
				headers: { "sec-fetch-site": "none" },
			},
		);
		expect(reply.cookies[REMEMBER_COOKIE]).toBeTruthy();
		expect((await devicesOf(world, userIdOf(reply)))[0]?.method).toBe("magic_link");
	});

	it("takes the choice on a magic link verify only from the app itself", async () => {
		const { world, mail } = await moduleWorld();
		const email = "query@ps.example.com";
		const verify = async (headers: Record<string, string>) => {
			await mounted(world, "magicLink", "POST", "/auth/magic-link/send", { body: { email } });
			const token = encodeURIComponent(mail.get(`magic:${email}`) ?? "");
			const path = `/auth/magic-link/verify?token=${token}&remember=true`;
			return mounted(world, "magicLink", "GET", path, { headers });
		};
		const followed = await verify({ "sec-fetch-site": "cross-site" });
		expect(followed.status).toBe(200);
		expect(followed.cookies).toEqual({});
		const fetched = await verify({ "sec-fetch-site": "same-origin" });
		expect(fetched.cookies[REMEMBER_COOKIE]).toBeTruthy();
	});
});

describe("built-in plugin routes that answer in JSON", () => {
	it("remembers an email code sign-in", async () => {
		const world = await createWorld();
		const user = await createUser(world, "carol");
		await call(world, "POST", "/auth/email-otp/send", { body: { email: user.email } });
		const reply = await call(world, "POST", "/auth/email-otp/verify", {
			body: { email: user.email, code: world.mail.get(`otp:${user.email}`), remember: true },
		});
		expect(reply.cookies[REMEMBER_COOKIE]).toBeTruthy();
	});

	it("carries a magic link choice to the opened link", async () => {
		const world = await createWorld();
		const user = await createUser(world, "dave");
		const sent = await call(world, "POST", "/auth/magic-link/send", {
			body: { email: user.email, remember: true },
		});
		const token = encodeURIComponent(world.mail.get(`magic:${user.email}`) ?? "");
		const reply = await call(world, "GET", `/auth/magic-link/verify?token=${token}`, {
			cookies: { [INTENT_COOKIE]: sent.cookies[INTENT_COOKIE] },
		});
		expect(reply.cookies[REMEMBER_COOKIE]).toBeTruthy();
		expect(await devicesOf(world, user.id)).toHaveLength(1);
	});

	it("keeps cookie sign-ins to one device", async () => {
		const world = await createWorld();
		const user = await createUser(world, "erin");
		await passwordSignIn(world, user);
		expect(await devicesOf(world, user.id)).toHaveLength(1);
	});
});
