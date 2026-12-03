/** Persistent sessions against a real theAuth backend reached through a stubbed `fetch`. */

import { NextRequest, NextResponse } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createTheAuthHandler } from "../../../core/src/http/router.js";
import { createTheAuth } from "../../../core/src/theauth.js";

vi.mock("server-only", () => ({}));

const jar = new Map<string, string>();
let readOnly = false;
const incoming = new Headers();
vi.mock("next/headers", () => ({
	cookies: async () => ({
		get: (name: string) => (jar.has(name) ? { value: jar.get(name) } : undefined),
		set: (name: string, value: string, options: { maxAge?: number }) => {
			if (readOnly) throw new Error("Cookies can only be modified in a Server Action");
			if (options.maxAge === 0) jar.delete(name);
			else jar.set(name, value);
		},
	}),
	headers: async () => incoming,
}));

const { createAuthConfig } = await import("../src/config.js");
const { withAuth } = await import("../src/middleware.js");
const { refreshSession } = await import("../src/refresh.js");
const { createRefreshRouteHandler, createSignOutRouteHandler } = await import(
	"../src/route-handlers.js"
);
const { setSessionCookiesFromBackend, adoptBackendSession } = await import(
	"../src/backend-session.js"
);

const BACKEND = "https://api.example.com";
const APP = "https://example.com";
const SECRET = "test-secret-test-secret-test-secret-0123456789";

const config = createAuthConfig({
	secret: SECRET,
	backendUrl: BACKEND,
	appUrl: APP,
	isProd: true,
	persistent: {},
});
const { sessionName, refresh: refreshName, markerName, csrfName } = config.cookies;

let handle: (request: Request) => Promise<Response>;
let outage: "network" | number | null = null;
const calls: string[] = [];
let users = 0;

beforeEach(async () => {
	jar.clear();
	readOnly = false;
	outage = null;
	calls.length = 0;
	const auth = await createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		baseUrl: BACKEND,
		auth: { session: { secret: SECRET, persistent: { secret: SECRET } } },
		emailPassword: { requireVerification: false, pbkdf2Iterations: 1000 },
	});
	handle = createTheAuthHandler(auth, { rateLimit: false, trustedOrigins: [APP] });
	vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
		calls.push(new URL(String(input)).pathname);
		if (outage === "network") throw new TypeError("fetch failed");
		if (outage) return new Response("{}", { status: outage });
		return handle(new Request(String(input), init));
	});
});

function backendSignUp(remember: boolean) {
	users += 1;
	return handle(
		new Request(`${BACKEND}/api/theauth/auth/email/sign-up`, {
			method: "POST",
			headers: { "content-type": "application/json", origin: APP },
			body: JSON.stringify({
				email: `next${users}@ps.example.com`,
				password: "adapter-password-1",
				remember,
			}),
		}),
	);
}

async function signedIn() {
	const response = NextResponse.next();
	await setSessionCookiesFromBackend(response, await backendSignUp(true), config);
	return {
		token: response.cookies.get(sessionName)?.value ?? "",
		remember: response.cookies.get(refreshName)?.value ?? "",
		marker: response.cookies.get(markerName)?.value ?? "",
		response,
	};
}

const mw = withAuth(config, { protectedPaths: ["/app", "/api/private"] });

const visit = (cookie: string, headers: Record<string, string> = {}, path = "/app/x") =>
	mw(new NextRequest(`${APP}${path}`, { headers: { cookie, ...headers } }));

describe("config", () => {
	it("points at the theAuth routes and cookie names when persistent is set", () => {
		expect(config.endpoints).toEqual({
			me: "/api/theauth/auth/session",
			refresh: "/api/theauth/auth/session/refresh",
			signOut: "/api/theauth/auth/sign-out",
		});
		expect(config.persistent).toEqual({
			sessionCookie: "theauth_session",
			rememberCookie: "theauth_remember",
		});
	});

	it("leaves the defaults alone without it", () => {
		const plain = createAuthConfig({ secret: SECRET, backendUrl: BACKEND, appUrl: APP });
		expect(plain.persistent).toBeUndefined();
		expect(plain.endpoints.refresh).toBe("/api/auth/refresh");
	});
});

describe("remember cookie passthrough from the backend sign-in", () => {
	it("stores the session and the remember token with the backend's lifetimes", async () => {
		const { token, remember, response } = await signedIn();
		expect(token.split(".")).toHaveLength(3);
		expect(remember.split(".")).toHaveLength(2);
		const maxAge = response.cookies.get(refreshName)?.maxAge ?? 0;
		expect(maxAge).toBeGreaterThan(29 * 86_400);
		expect(response.cookies.get(refreshName)?.httpOnly).toBe(true);
		expect(response.cookies.get(csrfName)?.value).toBeTruthy();
	});

	it("drops an earlier remember token when this sign-in was not remembered", async () => {
		const response = NextResponse.next();
		await setSessionCookiesFromBackend(response, await backendSignUp(false), config);
		expect(response.cookies.get(sessionName)?.value).toBeTruthy();
		expect(response.cookies.get(refreshName)).toMatchObject({ value: "", maxAge: 0 });
	});

	it("writes through the cookie store in a server action", async () => {
		expect(await adoptBackendSession(config, await backendSignUp(true))).toBeTruthy();
		expect(jar.get(sessionName)).toBeTruthy();
		expect(jar.get(refreshName)).toBeTruthy();
	});

	it("writes nothing for a failed sign-in", async () => {
		expect(await adoptBackendSession(config, new Response("{}", { status: 401 }))).toBeNull();
		expect(jar.size).toBe(0);
	});
});

describe("middleware page gate", () => {
	it("rotates when only the remember cookie is left and forwards the new session", async () => {
		const { remember } = await signedIn();
		const res = await visit(`${refreshName}=${remember}`);
		expect(res.status).toBe(200);
		const token = res.cookies.get(sessionName)?.value ?? "";
		expect(token).toBeTruthy();
		expect(res.cookies.get(refreshName)?.value).not.toBe(remember);
		expect(res.headers.get("x-middleware-request-cookie")).toContain(`${sessionName}=${token}`);
	});

	it.each([
		["a cross-site navigation", { "sec-fetch-site": "cross-site" }, "/app/x"],
		["a subresource request", { "sec-fetch-dest": "image" }, "/app/x"],
		["an API route", {}, "/api/private/x"],
	])("never rotates for %s", async (_name, headers, path) => {
		const { remember } = await signedIn();
		const res = await visit(`${refreshName}=${remember}`, headers, path);
		expect(calls).toEqual([]);
		expect(res.cookies.get(refreshName)).toBeUndefined();
	});

	it("clears the remember cookie and redirects when the device is over", async () => {
		const res = await visit(`${refreshName}=gone.token`);
		expect(res.status).toBe(307);
		expect(res.cookies.get(refreshName)).toMatchObject({ value: "", maxAge: 0 });
	});

	it.each(["network", 503, 429] as const)("neither signs out nor redirects on %s", async (kind) => {
		const { remember } = await signedIn();
		outage = kind;
		const res = await visit(`${refreshName}=${remember}`);
		expect(res.status).toBe(503);
		expect(res.cookies.get(refreshName)).toBeUndefined();
	});
});

describe("refreshSession", () => {
	it("rotates and stores the new cookies", async () => {
		const { remember } = await signedIn();
		jar.set(refreshName, remember);
		const result = await refreshSession(config);
		expect(result?.accessToken).toBe(jar.get(sessionName));
		expect(jar.get(refreshName)).not.toBe(remember);
		expect(jar.get(markerName)).toBeTruthy();
	});

	it("keeps the cookies while the session is still live", async () => {
		const { token, remember } = await signedIn();
		jar.set(sessionName, token);
		jar.set(refreshName, remember);
		expect((await refreshSession(config))?.accessToken).toBe(token);
		expect(jar.get(refreshName)).toBe(remember);
	});

	it("does not rotate where cookies cannot be written", async () => {
		const { remember } = await signedIn();
		jar.set(refreshName, remember);
		readOnly = true;
		expect(await refreshSession(config)).toBeNull();
		expect(calls).toEqual([]);
	});
});

describe("refresh route handler", () => {
	const post = (origin: string) =>
		createRefreshRouteHandler(config)(
			new Request(`${APP}/api/refresh`, { method: "POST", headers: { origin } }),
		);

	it("refuses another origin without touching the backend", async () => {
		jar.set(refreshName, (await signedIn()).remember);
		expect((await post("https://evil.example")).status).toBe(403);
		expect(calls).toEqual([]);
	});

	it("answers 200 after a rotation, 401 when over and 503 on an outage", async () => {
		jar.set(refreshName, (await signedIn()).remember);
		expect((await post(APP)).status).toBe(200);
		outage = "network";
		jar.delete(sessionName);
		expect((await post(APP)).status).toBe(503);
		expect(jar.get(refreshName)).toBeTruthy();
		outage = null;
		jar.set(refreshName, "gone.token");
		expect((await post(APP)).status).toBe(401);
		expect(jar.get(refreshName)).toBeUndefined();
	});
});

describe("sign out", () => {
	it("ends the device on the backend, even after the access cookie lapsed", async () => {
		const { remember } = await signedIn();
		jar.set(refreshName, remember);
		const res = await createSignOutRouteHandler(config)(
			new Request(`${APP}/api/sign-out`, { method: "POST", headers: { origin: APP } }),
		);
		expect(res.status).toBe(200);
		expect(jar.size).toBe(0);
		jar.set(refreshName, remember);
		expect(await refreshSession(config)).toBeNull();
	});

	it("still needs the CSRF token from another origin", async () => {
		jar.set(refreshName, (await signedIn()).remember);
		const res = await createSignOutRouteHandler(config)(
			new Request(`${APP}/api/sign-out`, {
				method: "POST",
				headers: { origin: "https://evil.example" },
			}),
		);
		expect(res.status).toBe(403);
		expect(jar.get(refreshName)).toBeTruthy();
	});
});
