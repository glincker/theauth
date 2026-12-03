/** One persistent sessions scenario every framework adapter runs through its own plumbing. */

import { expect } from "vitest";
import type { TheAuth } from "../../core/src/theauth.js";
import { createTheAuth } from "../../core/src/theauth.js";

export const ORIGIN = "http://app.test";
export const BASE_PATH = "/api/theauth";
export const SESSION_COOKIE = "theauth_session";
export const REMEMBER_COOKIE = "theauth_remember";
const SECRET = "adapter-session-secret-at-least-32-bytes";

export function persistentAuth(persistent = true): Promise<TheAuth> {
	return createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		baseUrl: ORIGIN,
		auth: {
			session: { secret: SECRET, ...(persistent && { persistent: { secret: SECRET } }) },
		},
		emailPassword: { requireVerification: false, pbkdf2Iterations: 1000 },
	});
}

export interface Sent {
	status: number;
	setCookies: string[];
	text: string;
}

export interface Call {
	method: string;
	/** Absolute path on the app. */
	path: string;
	headers: Record<string, string>;
	body?: string;
}

export type Send = (call: Call) => Promise<Sent>;

/** Cookie values a response sets, deletions left out. */
export function cookiesOf(sent: Sent): Record<string, string> {
	const out: Record<string, string> = {};
	for (const header of sent.setCookies) {
		const pair = header.split(";", 1)[0] ?? "";
		const at = pair.indexOf("=");
		if (pair.slice(at + 1)) out[pair.slice(0, at)] = pair.slice(at + 1);
	}
	return out;
}

const jar = (cookies: Record<string, string | undefined>): string =>
	Object.entries(cookies)
		.filter(([, value]) => value)
		.map(([name, value]) => `${name}=${value}`)
		.join("; ");

function call(send: Send, method: string, path: string, cookie = "", body?: unknown) {
	return send({
		method,
		path: `${BASE_PATH}${path}`,
		headers: {
			...(method !== "GET" && { origin: ORIGIN }),
			...(body !== undefined && { "content-type": "application/json" }),
			...(cookie && { cookie }),
		},
		...(body !== undefined && { body: JSON.stringify(body) }),
	});
}

let accounts = 0;

export async function signUpRemembered(send: Send) {
	accounts += 1;
	const sent = await call(send, "POST", "/auth/email/sign-up", "", {
		email: `adapter${accounts}@ps.example.com`,
		password: "adapter-password-1",
		remember: true,
	});
	expect(sent.status, sent.text).toBe(201);
	const cookies = cookiesOf(sent);
	expect(cookies[SESSION_COOKIE]).toBeTruthy();
	expect(cookies[REMEMBER_COOKIE]).toBeTruthy();
	return cookies;
}

/** Remember cookie passthrough, the refresh route and the device routes. */
export async function expectRoutes(send: Send): Promise<void> {
	const first = await signUpRemembered(send);
	const remember = jar({ [REMEMBER_COOKIE]: first[REMEMBER_COOKIE] });

	const evil = await send({
		method: "POST",
		path: `${BASE_PATH}/auth/session/refresh`,
		headers: { origin: "http://evil.test", cookie: remember },
	});
	expect(evil.status).toBe(403);

	const refreshed = await call(send, "POST", "/auth/session/refresh", remember);
	expect(refreshed.status, refreshed.text).toBe(200);
	expect(refreshed.setCookies).toHaveLength(2);
	const next = cookiesOf(refreshed);
	expect(next[REMEMBER_COOKIE]).not.toBe(first[REMEMBER_COOKIE]);

	const session = jar({ [SESSION_COOKIE]: next[SESSION_COOKIE] });
	const listed = await call(send, "GET", "/auth/session-families", session);
	expect(listed.status, listed.text).toBe(200);
	const [device] = (JSON.parse(listed.text) as { devices: Array<{ id: string }> }).devices;
	const path = `/auth/session-families/${device?.id}`;
	expect((await call(send, "PATCH", path, session, { label: "Laptop" })).status).toBe(204);
	expect((await call(send, "POST", `${path}/forget`, session)).status).toBe(204);
	const removed = await call(send, "DELETE", path, session);
	expect(removed.status).toBe(204);
	expect(removed.setCookies).toHaveLength(2);
}

export interface Gated extends Sent {
	/** What the app code after the gate saw: the signed in user id, or null. */
	userId: string | null;
}

export type Visit = (call: Pick<Call, "method" | "headers">) => Promise<Gated>;

/** The id of the user whose session the `Cookie` header carries, as downstream code sees it. */
export async function userSeen(auth: TheAuth, cookieHeader: string): Promise<string | null> {
	const token = new RegExp(`(?:^|; )${SESSION_COOKIE}=([^;]+)`).exec(cookieHeader)?.[1];
	const session = token ? await auth.auth.session?.validate(decodeURIComponent(token)) : null;
	return session?.userId ?? null;
}

/** A page visit with only the remember cookie signs back in, and later code sees the session. */
export async function expectPageGate(send: Send, visit: Visit): Promise<void> {
	const first = await signUpRemembered(send);
	const remember = jar({ [REMEMBER_COOKIE]: first[REMEMBER_COOKIE] });

	const crossSite = await visit({
		method: "GET",
		headers: { cookie: remember, "sec-fetch-site": "cross-site" },
	});
	expect(crossSite.userId).toBeNull();
	expect(crossSite.setCookies).toEqual([]);

	const gated = await visit({ method: "GET", headers: { cookie: remember } });
	expect(gated.status, gated.text).toBe(200);
	expect(gated.userId).toBeTruthy();
	expect(gated.setCookies).toHaveLength(2);
	const next = cookiesOf(gated);
	expect(next[SESSION_COOKIE]).toBeTruthy();
	expect(next[REMEMBER_COOKIE]).not.toBe(first[REMEMBER_COOKIE]);

	const again = await visit({ method: "GET", headers: { cookie: jar(next) } });
	expect(again.userId).toBe(gated.userId);
	expect(again.setCookies).toEqual([]);

	const signedOut = await visit({
		method: "GET",
		headers: { cookie: `${REMEMBER_COOKIE}=nope.nope` },
	});
	expect(signedOut.userId).toBeNull();
	expect(signedOut.setCookies).toHaveLength(1);
}
