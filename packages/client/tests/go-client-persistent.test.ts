/** Persistent sessions with the theauth-go client: the remember choice and one refresh and retry. */

import { describe, expect, it, vi } from "vitest";
import { createTheAuthGoClient } from "../src/go-client.js";
import type { TheAuthGoClientOptions } from "../src/go-types.js";
import { createSessionRefresher } from "../src/session-refresh.js";

const json = (status: number, body: unknown) =>
	new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});

const expired = () => json(401, { code: "session_expired", message: "Session expired" });
const refreshed = () =>
	json(200, { ok: true, rotated: true, sessionExpiresAt: "2027-01-01T00:00:00Z" });
const user = () => json(200, { id: "u1", email: "a@b.co" });

function server(replies: Array<() => Response>) {
	const calls: Array<{ url: string; init: RequestInit }> = [];
	const fetchFn = vi.fn(async (url: string, init: RequestInit) => {
		calls.push({ url, init });
		const next = replies.shift();
		if (!next) throw new Error(`unexpected call ${url}`);
		return next();
	});
	return { calls, fetch: fetchFn as unknown as typeof fetch };
}

const client = (fetchFn: typeof fetch, options: TheAuthGoClientOptions = {}) =>
	createTheAuthGoClient({ fetch: fetchFn, tabs: { locks: null }, ...options });

describe("remember on sign-in", () => {
	it.each([
		["login", "/auth/email-password/signin"],
		["signup", "/auth/email-password/signup"],
	] as const)("%s sends the choice in the body", async (method, path) => {
		const s = server([() => json(200, { ok: true, step: "full" })]);
		await client(s.fetch)[method]({ email: "a@b.co", password: "pw", remember: true });
		expect(s.calls[0]?.url).toBe(path);
		expect(JSON.parse(s.calls[0]?.init.body as string)).toMatchObject({ remember: true });
	});
});

describe("expired session", () => {
	it("refreshes once under the client's mount and retries once", async () => {
		const s = server([expired, refreshed, user]);
		const res = await client(s.fetch, {
			basePath: "/idp",
			headers: { "X-App": "1" },
		}).session.get();
		expect(res).toMatchObject({ success: true, data: { id: "u1" } });
		expect(s.calls.map((c) => `${c.init.method ?? "GET"} ${c.url}`)).toEqual([
			"GET /idp/me",
			"POST /idp/session/refresh",
			"GET /idp/me",
		]);
		expect(s.calls[1]?.init.credentials).toBe("include");
		expect(new Headers(s.calls[1]?.init.headers).get("x-app")).toBe("1");
		expect(new Headers(s.calls[2]?.init.headers).get("x-app")).toBe("1");
	});

	it("does not loop when the retry is refused again", async () => {
		const s = server([expired, refreshed, expired]);
		const res = await client(s.fetch).session.get();
		expect(res.success).toBe(false);
		expect(s.calls).toHaveLength(3);
	});

	it("shares one refresh between parallel calls", async () => {
		const s = server([expired, expired, refreshed, user, user]);
		const auth = client(s.fetch);
		const results = await Promise.all([auth.session.get(), auth.session.get()]);
		expect(results.map((r) => r.success)).toEqual([true, true]);
		expect(s.calls.filter((c) => c.url.endsWith("/session/refresh"))).toHaveLength(1);
	});

	it("reports the original 401 when the device is over", async () => {
		const s = server([expired, () => json(401, { code: "remember_expired", message: "over" })]);
		const res = await client(s.fetch).session.get();
		expect(!res.success && [res.error.status, res.error.code]).toEqual([401, "session_expired"]);
	});

	it.each([
		["a 503", () => json(503, { code: "refresh_unavailable", message: "later" }), 503],
		[
			"a network error",
			(): Response => {
				throw new TypeError("offline");
			},
			0,
		],
	])("never reports a sign-out for %s", async (_name, reply, status) => {
		const s = server([expired, reply]);
		const res = await client(s.fetch).session.get();
		expect(!res.success && res.error.status).toBe(status);
		expect(!res.success && res.error.code).not.toBe("session_expired");
	});

	it("ignores any other 401", async () => {
		const s = server([() => json(401, { code: "auth.unauthenticated", message: "no" })]);
		await client(s.fetch).session.get();
		expect(s.calls).toHaveLength(1);
	});

	it.each([
		["a bearer token", { getToken: () => "tha_token" }],
		["autoRefresh off", { autoRefresh: false }],
	])("leaves the 401 alone with %s", async (_name, options) => {
		const s = server([expired]);
		await client(s.fetch, options).session.get();
		expect(s.calls).toHaveLength(1);
	});
});

describe("refresher against theauth-go", () => {
	it("takes the refresh route and reads the flat error shape", async () => {
		const s = server([() => json(401, { code: "remember_reused", message: "reused" })]);
		const refresher = createSessionRefresher({
			basePath: "/auth",
			refreshPath: "/session/refresh",
			fetch: s.fetch,
			tabs: { locks: null },
		});
		const result = await refresher.refresh();
		expect(s.calls[0]?.url).toBe("/auth/session/refresh");
		expect(result).toMatchObject({ success: false, code: "remember_reused", sessionEnded: true });
	});
});
