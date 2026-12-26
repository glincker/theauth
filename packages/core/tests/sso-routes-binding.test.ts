/** The SSO login routes bind each sign-in to the browser that started it. */
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createSsoModule } from "../src/auth/sso.js";
import type { SsoConfig } from "../src/auth/sso-types.js";
import { sessionFixture } from "./session-fixture.js";

const ISSUER = "https://idp.example";
const BASE = "http://localhost";

afterEach(() => vi.unstubAllGlobals());

async function setup(config: Partial<SsoConfig> = {}, trustedProxy?: { trustedHeader: string }) {
	const { db } = await sessionFixture(["root"]);
	const { publicKey, privateKey } = await generateKeyPair("RS256");
	const jwk = { ...(await exportJWK(publicKey)), kid: "k", alg: "RS256" };
	// The provider signs whatever nonce the current test says it saw.
	const issued: { nonce?: string } = {};
	vi.stubGlobal("fetch", async (input: string | URL) => {
		const url = String(input);
		if (url.endsWith("/.well-known/openid-configuration")) {
			return Response.json({
				authorization_endpoint: `${ISSUER}/auth`,
				token_endpoint: `${ISSUER}/token`,
				jwks_uri: `${ISSUER}/jwks`,
			});
		}
		if (url === `${ISSUER}/jwks`) return Response.json({ keys: [jwk] });
		const id = await new SignJWT({ email: "u@example.com", nonce: issued.nonce })
			.setProtectedHeader({ alg: "RS256", kid: "k" })
			.setIssuer(ISSUER)
			.setAudience("client")
			.setSubject("s1")
			.setExpirationTime("5m")
			.sign(privateKey);
		return Response.json({ access_token: "at", id_token: id, token_type: "Bearer" });
	});
	const sso = createSsoModule(
		{
			allowAnyEmailDomain: true,
			oidc: [
				{
					id: "idp",
					name: "IdP",
					issuer: ISSUER,
					clientId: "client",
					clientSecret: "secret",
					callbackUrl: "https://app.example.com/cb",
				},
			],
			...config,
		},
		db,
		{ trustedProxy },
	);
	const connect = (domain: string) =>
		sso.createConnection({ orgId: "org_1", providerId: "idp", type: "oidc", domain });
	const conn = await connect("example.com");
	const get = async (path: string, cookie = "", headers: Record<string, string> = {}) => {
		const res = await sso.handleRequest(
			new Request(`${BASE}${path}`, { headers: { ...headers, cookie } }),
		);
		if (!res) throw new Error("no response");
		return res;
	};
	const start = async (query = "") => {
		const res = await get(`/auth/sso/oidc/${conn.id}${query}`);
		const location = new URL(res.headers.get("location") ?? "");
		issued.nonce = location.searchParams.get("nonce") ?? undefined;
		return {
			state: location.searchParams.get("state") ?? "",
			nonce: location.searchParams.get("nonce"),
			cookie: res.headers.get("set-cookie")?.split(";")[0] ?? "",
		};
	};
	const finish = (state: string, cookie: string, id = conn.id) =>
		get(`/auth/sso/oidc/${id}/callback?code=c&state=${encodeURIComponent(state)}`, cookie);
	return { sso, conn, connect, get, start, finish, issued };
}

describe("OIDC sign-in over handleRequest", () => {
	it("issues its own state and nonce and completes in the same browser", async () => {
		const t = await setup();
		const flow = await t.start("?state=app-value&nonce=chosen");
		expect(flow.state).not.toBe("app-value");
		expect(flow.nonce).not.toBe("chosen");
		const res = await t.finish(flow.state, flow.cookie);
		expect(res.status).toBe(200);
		expect(await res.json()).toMatchObject({ orgId: "org_1", relayState: "app-value" });
	});

	it("refuses a callback without state, without the cookie, or replayed", async () => {
		const t = await setup();
		const flow = await t.start();
		expect((await t.get(`/auth/sso/oidc/${t.conn.id}/callback?code=c`)).status).toBe(401);
		expect((await t.finish(flow.state, "")).status).toBe(401);
		expect((await t.finish(flow.state, flow.cookie)).status).toBe(200);
		expect((await t.finish(flow.state, flow.cookie)).status).toBe(401);
	});

	it("refuses a state issued for another connection", async () => {
		const t = await setup();
		const other = await t.connect("other.example");
		const flow = await t.start();
		expect((await t.finish(flow.state, flow.cookie, other.id)).status).toBe(401);
	});

	it("refuses an ID token carrying another nonce", async () => {
		const t = await setup();
		const flow = await t.start();
		t.issued.nonce = "somebody-else";
		expect((await t.finish(flow.state, flow.cookie)).status).toBe(401);
	});
});

describe("SSO connection routes with a host authorizer", () => {
	it("tells the authorizer which organization the connection belongs to", async () => {
		const seen: (string | undefined)[] = [];
		const t = await setup({
			authorizeConnectionRoutes: async (_request, ctx) => {
				seen.push(ctx?.orgId);
				return false;
			},
		});
		const call = (method: string, path: string, body?: unknown) =>
			t.sso.handleRequest(
				new Request(`${BASE}${path}`, {
					method,
					...(body !== undefined && { body: JSON.stringify(body) }),
				}),
			);
		await call("GET", "/auth/sso/connections/org_9");
		await call("DELETE", `/auth/sso/connections/${t.conn.id}`);
		await call("POST", "/auth/sso/connections", { orgId: "org_7" });
		expect(seen).toEqual(["org_9", "org_1", "org_7"]);
	});
});
describe("SSO connection routes while impersonating", () => {
	it("refuse before the host authorizer is asked", async () => {
		const { db, sessions, tokenFor } = await sessionFixture(["root"]);
		let asked = false;
		const sso = createSsoModule(
			{
				allowAnyEmailDomain: true,
				authorizeConnectionRoutes: async () => {
					asked = true;
					return true;
				},
			},
			db,
			{ access: { sessionManager: sessions } },
		);
		const token = await tokenFor("root", { sessionType: "impersonation" });
		const res = await sso.handleRequest(
			new Request("http://localhost/auth/sso/connections/org_1", {
				headers: { Authorization: `Bearer ${token}` },
			}),
		);
		expect(res?.status).toBe(403);
		expect(asked).toBe(false);
	});
});

describe("SSO login limits", () => {
	it("limit the client that keeps failing, not the whole connection", async () => {
		const t = await setup({ rateLimitMax: 2 }, { trustedHeader: "x-real-ip" });
		const attempt = async (ip: string, good: boolean) => {
			const flow = await t.start();
			if (!good) t.issued.nonce = "somebody-else";
			const path = `/auth/sso/oidc/${t.conn.id}/callback?code=c&state=${flow.state}`;
			return (await t.get(path, flow.cookie, { "x-real-ip": ip })).status;
		};
		expect(await attempt("203.0.113.1", false)).toBe(401);
		expect(await attempt("203.0.113.1", false)).toBe(401);
		expect(await attempt("203.0.113.1", false)).toBe(429);
		expect(await attempt("198.51.100.7", true)).toBe(200);
	});
});
