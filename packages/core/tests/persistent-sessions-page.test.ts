/** What a server rendered page gate gets back from `refreshFromRequest`. */

import { describe, expect, it } from "vitest";
import { toWebRequest } from "../src/http/node.js";
import type { World } from "./persistent/world.js";
import {
	BASE,
	createUser,
	createWorld,
	passwordSignIn,
	REMEMBER_COOKIE,
	SESSION_COOKIE,
} from "./persistent/world.js";

const gate = (world: World, cookie: string, headers: Record<string, string> = {}) => {
	const auth = world.instance().auth;
	if (!auth.persistentSessions) throw new Error("persistent sessions are off");
	return auth.persistentSessions.refreshFromRequest(
		new Request(`${BASE}/page`, { headers: { cookie, ...headers } }),
	);
};

async function signedIn() {
	const world = await createWorld();
	const reply = await passwordSignIn(world, await createUser(world, "alice"));
	return { world, remember: reply.cookies[REMEMBER_COOKIE] ?? "" };
}

describe("page gate result", () => {
	it("returns structured cookies and the Cookie header to use for the rest of the request", async () => {
		const { world, remember } = await signedIn();
		const result = await gate(
			world,
			`theme=dark; ${SESSION_COOKIE}=stale; ${REMEMBER_COOKIE}=${remember}`,
		);
		expect(result.success).toBe(true);
		expect(result.cookies.map((c) => c.name)).toEqual([SESSION_COOKIE, REMEMBER_COOKIE]);
		for (const cookie of result.cookies) {
			expect(cookie).toMatchObject({ path: "/", httpOnly: true, secure: true, sameSite: "lax" });
			expect(cookie.expires?.getTime()).toBeGreaterThan(Date.now());
		}
		expect(result.cookieHeader).toContain("theme=dark");
		const next = await gate(world, result.cookieHeader);
		expect(next.success && next.data.rotated).toBe(false);
		expect(next.setCookies).toEqual([]);
		expect(next.cookieHeader).toBe(result.cookieHeader);
	});

	it("drops cleared cookies from the Cookie header", async () => {
		const { world } = await signedIn();
		const result = await gate(world, `theme=dark; ${REMEMBER_COOKIE}=bad.token`);
		expect(result.success).toBe(false);
		expect(result.cookies).toEqual([
			expect.objectContaining({ name: REMEMBER_COOKIE, value: "", maxAge: 0 }),
		]);
		expect(result.cookieHeader).toBe("theme=dark");
	});
});

describe("toWebRequest without a body", () => {
	it("leaves the stream of a POST untouched", async () => {
		const req = {
			url: "/page",
			method: "POST",
			headers: { host: "app.test", "content-length": "5" },
			socket: {},
			[Symbol.asyncIterator]() {
				throw new Error("body was read");
			},
		};
		const web = await toWebRequest(req as never, { skipBody: true });
		expect(web.method).toBe("POST");
		expect(web.body).toBeNull();
		expect(web.headers.has("content-length")).toBe(false);
	});
});
