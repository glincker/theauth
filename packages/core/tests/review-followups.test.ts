/** Session, permission and browser checks on the identity routes. */

import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterEach, describe, expect, it, vi } from "vitest";
import { oauth } from "../src/auth/oauth/plugin.js";
import { oauthAccounts } from "../src/auth/oauth/schema.js";
import type { OAuthProvider } from "../src/auth/oauth/types.js";
import { createOrgModule } from "../src/auth/organization.js";
import { organization } from "../src/auth/organization-plugin.js";
import { isImpersonationRequest } from "../src/auth/request-user.js";
import { createSsoModule } from "../src/auth/sso.js";
import type { SsoConfig } from "../src/auth/sso-types.js";
import { createTables } from "../src/db/migrations.js";
import { oneTimeTokens, passkeyCredentials, users } from "../src/db/schema.js";
import { createTheAuthHandler } from "../src/http/index.js";
import { createTheAuth } from "../src/theauth.js";
import { generateTestKeys } from "./fixtures/saml/test-signer.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";

afterEach(() => vi.unstubAllGlobals());

const BASE = "https://app.example.com";

async function addUsers(db: Awaited<ReturnType<typeof sessionFixture>>["db"], ids: string[]) {
	const now = new Date();
	for (const id of ids) {
		await db
			.insert(users)
			.values({ id, email: `${id}@example.com`, createdAt: now, updatedAt: now });
	}
}

describe("POST /auth/email/verify", () => {
	async function run(withSession: boolean) {
		let token = "";
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			auth: { session: { secret: TEST_SESSION_SECRET } },
			emailVerification: {
				sendVerificationEmail: async (_email, t) => {
					token = t;
				},
				verifyUrl: `${BASE}/verify`,
			},
			emailPassword: { requireVerification: false },
		});
		await createTables(theauth.db, "sqlite");
		const handler = createTheAuthHandler(theauth, { basePath: "/api" });
		const post = (path: string, body: unknown, cookie = "") =>
			handler(
				new Request(`${BASE}/api${path}`, {
					method: "POST",
					headers: { "content-type": "application/json", cookie },
					body: JSON.stringify(body),
				}),
			);
		const signUp = await post("/auth/email/sign-up", {
			email: "a@example.com",
			password: "correct horse battery",
		});
		const cookie = signUp.headers.get("set-cookie")?.split(";")[0] ?? "";
		const userId = ((await signUp.json()) as { user: { id: string } }).user.id;
		await post("/auth/email/resend-verification", { email: "a@example.com" });
		await theauth.db.insert(passkeyCredentials).values({
			id: "pk",
			userId,
			credentialId: "cred",
			publicKey: "key",
			createdAt: new Date(),
			lastUsedAt: new Date(),
		});
		const res = await post("/auth/email/verify", { token }, withSession ? cookie : "");
		expect(res.status).toBe(200);
		return (await theauth.db.select().from(passkeyCredentials)).length;
	}

	it("keeps what the account's own session added", async () => {
		expect(await run(true)).toBe(1);
	});

	it("removes it when confirmed without that session", async () => {
		expect(await run(false)).toBe(0);
	});
});

describe("organization() plugin permissions", () => {
	const ROLES = [
		{ name: "owner", permissions: ["members:invite", "members:roles", "members:remove"] },
		{ name: "admin", permissions: [] },
		{ name: "inviter", permissions: ["members:invite"] },
		{ name: "editor", permissions: ["members:roles"] },
		{ name: "remover", permissions: ["members:remove"] },
		{ name: "member", permissions: [] },
	];

	async function build() {
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			auth: { session: { secret: TEST_SESSION_SECRET } },
			plugins: [organization({ defaultRoles: ROLES })],
		});
		const ids = ["owner", "admin", "inviter", "editor", "remover", "member"];
		await addUsers(theauth.db, ids);
		const org = createOrgModule({ defaultRoles: ROLES }, theauth.db);
		const { id } = await org.create({ name: "Acme", slug: "acme", ownerId: "owner" });
		for (const user of ids.slice(1)) await org.addMember(id, user, user);
		return async (user: string, method: string, path: string, body?: unknown) => {
			const token = (await theauth.auth.session?.create(user))?.token;
			const res = await theauth.plugins.handleRequest(
				new Request(`http://localhost/auth/org/${id}${path}`, {
					method,
					headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
					...(body !== undefined && { body: JSON.stringify(body) }),
				}),
			);
			return res?.status;
		};
	}

	const invite = { email: "n@example.com", role: "member" };

	it("refuses the admin role name without the permission", async () => {
		const as = await build();
		expect(await as("admin", "POST", "/invite", invite)).toBe(403);
		expect(await as("admin", "PATCH", "/members/member", { role: "member" })).toBe(403);
		expect(await as("admin", "DELETE", "/members/member")).toBe(403);
	});

	it("allows whoever holds the permission", async () => {
		const as = await build();
		expect(await as("inviter", "POST", "/invite", invite)).toBe(201);
		expect(await as("editor", "PATCH", "/members/member", { role: "member" })).toBe(200);
		expect(await as("remover", "DELETE", "/members/member")).toBe(200);
	});
});

describe("organization name over handleRequest", () => {
	it("must be a string on create and update", async () => {
		const fx = await sessionFixture(["owner"]);
		const org = createOrgModule({}, fx.db, {
			resolveUser: async () => ({ id: "owner" }),
		});
		const call = fx.caller(org.handleRequest);
		const bad = await call("POST", "/auth/org", { name: { a: 1 }, slug: "s" });
		expect(bad?.status).toBe(400);
		const made = await org.create({ name: "Acme", slug: "acme", ownerId: "owner" });
		expect((await call("PATCH", `/auth/org/${made.id}`, { name: 5 }))?.status).toBe(400);
		expect((await call("PATCH", `/auth/org/${made.id}`, { name: "New" }))?.status).toBe(200);
	});
});

describe("impersonation check", () => {
	it("looks at the Bearer token and the session cookie", async () => {
		const { sessions, tokenFor } = await sessionFixture(["root"]);
		const plain = await tokenFor("root");
		const marked = await tokenFor("root", { sessionType: "impersonation" });
		const request = (bearer: string, cookie: string) =>
			new Request(`${BASE}/x`, {
				headers: { authorization: `Bearer ${bearer}`, cookie: `theauth_session=${cookie}` },
			});
		expect(await isImpersonationRequest(request(plain, marked), sessions)).toBe(true);
		expect(await isImpersonationRequest(request(marked, plain), sessions)).toBe(true);
		expect(await isImpersonationRequest(request(plain, plain), sessions)).toBe(false);
	});
});

const mock: OAuthProvider = {
	id: "mock",
	name: "Mock",
	authorizationUrl: "https://idp.example/auth",
	tokenUrl: "https://idp.example/token",
	userInfoUrl: "https://idp.example/userinfo",
	scopes: ["email"],
	async getAuthorizationUrl(state) {
		return `https://idp.example/auth?state=${state}`;
	},
	async exchangeCode() {
		return { accessToken: "at", tokenType: "Bearer", raw: {} };
	},
	async getUserInfo() {
		return { id: "p-1", email: "work@example.com", emailVerified: true, raw: {} };
	},
};

describe("pending account link", () => {
	async function start(useAdapter: boolean) {
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			baseUrl: BASE,
			auth: {
				session: { secret: TEST_SESSION_SECRET },
				...(useAdapter && {
					adapter: {
						resolveUser: async (request: Request) =>
							request.headers.get("x-user") === "bob" ? { id: "bob" } : null,
					},
				}),
			},
			plugins: [oauth({ providers: { mock } })],
		});
		await addUsers(theauth.db, ["bob"]);
		const token = useAdapter ? "" : ((await theauth.auth.session?.create("bob"))?.token ?? "");
		const res = await theauth.plugins.handleRequest(
			new Request(`${BASE}/auth/oauth/link`, {
				method: "POST",
				headers: {
					"content-type": "application/json",
					...(useAdapter ? { "x-user": "bob" } : { authorization: `Bearer ${token}` }),
				},
				body: JSON.stringify({ provider: "mock" }),
			}),
		);
		const { url } = (await res?.json()) as { url: string };
		const cookie = res?.headers.get("set-cookie")?.split(";")[0] ?? "";
		const finish = async (headers: Record<string, string> = {}) => {
			const state = new URL(url).searchParams.get("state") ?? "";
			const done = await theauth.plugins.handleRequest(
				new Request(`${BASE}/auth/oauth/callback/mock?code=c&state=${state}`, {
					headers: { cookie, ...headers },
				}),
			);
			return done?.status;
		};
		const linked = async () => (await theauth.db.select().from(oauthAccounts)).length;
		return { theauth, finish, linked };
	}

	it("completes while the starting session is live", async () => {
		const t = await start(false);
		expect(await t.finish()).toBe(302);
		expect(await t.linked()).toBe(1);
	});

	it("is refused once the starting session ended", async () => {
		const t = await start(false);
		await t.theauth.auth.session?.revokeAll("bob");
		expect(await t.finish()).toBe(403);
		expect(await t.linked()).toBe(0);
	});

	it("needs a current user when an adapter supplied the starter", async () => {
		const t = await start(true);
		expect(await t.finish()).toBe(403);
		expect(await t.linked()).toBe(0);
	});

	it("completes for the same adapter user", async () => {
		const t = await start(true);
		expect(await t.finish({ "x-user": "bob" })).toBe(302);
	});
});

const ISSUER = "https://idp.example";

async function ssoSetup(config: Partial<SsoConfig> = {}, baseUrl?: string) {
	const { db } = await sessionFixture([]);
	const { publicKey, privateKey } = await generateKeyPair("RS256");
	const jwk = { ...(await exportJWK(publicKey)), kid: "k", alg: "RS256" };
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
		const id = await new SignJWT({ email: "u@example.com", nonce: "other" })
			.setProtectedHeader({ alg: "RS256", kid: "k" })
			.setIssuer(ISSUER)
			.setAudience("client")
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
					callbackUrl: `${BASE}/cb`,
				},
			],
			saml: [
				{
					id: "okta",
					name: "Okta",
					entryPoint: "https://idp.example/sso",
					issuer: "sp",
					idpEntityId: ISSUER,
					cert: TEST_CERT,
					callbackUrl: `${BASE}/acs`,
				},
			],
			...config,
		},
		db,
		{ baseUrl },
	);
	const oidc = await sso.createConnection({
		orgId: "o",
		providerId: "idp",
		type: "oidc",
		domain: "a.example",
	});
	const saml = await sso.createConnection({
		orgId: "o",
		providerId: "okta",
		type: "saml",
		domain: "b.example",
	});
	const call = async (path: string, init?: RequestInit) => {
		const res = await sso.handleRequest(new Request(`http://localhost${path}`, init));
		if (!res) throw new Error("no response");
		return res;
	};
	return { db, call, oidc, saml };
}

// Public half of a throwaway key, only so the provider config parses.
const TEST_CERT = generateTestKeys().publicKey;

describe("SAML RelayState", () => {
	async function start(config: Partial<SsoConfig> = {}) {
		const t = await ssoSetup(config);
		const res = await t.call(`/auth/sso/saml/${t.saml.id}`);
		const relay = new URL(res.headers.get("location") ?? "").searchParams.get("RelayState") ?? "";
		const cookie = res.headers.get("set-cookie") ?? "";
		const acs = async (header: string) => {
			const form = new FormData();
			form.set("SAMLResponse", btoa("<nothing/>"));
			form.set("RelayState", relay);
			const out = await t.call(`/auth/sso/saml/${t.saml.id}/acs`, {
				method: "POST",
				body: form,
				headers: { cookie: header },
			});
			return ((await out.json()) as { code: string }).code;
		};
		return { cookie, acs };
	}

	it("is tied to the browser that started the sign-in", async () => {
		const t = await start();
		expect(t.cookie).toMatch(/SameSite=None/i);
		expect(t.cookie).toMatch(/Secure/i);
		expect(await t.acs("")).toBe("SAML_REQUEST_NOT_FOUND");
		// The refusal above must not have used up the pending request.
		expect(await t.acs(t.cookie.split(";")[0] ?? "")).not.toBe("SAML_REQUEST_NOT_FOUND");
	});

	it("can be left unbound for split-host setups", async () => {
		const t = await start({ samlBrowserBinding: false });
		expect(await t.acs("")).not.toBe("SAML_REQUEST_NOT_FOUND");
	});
});

describe("OIDC sign-in start", () => {
	const rows = async (db: Awaited<ReturnType<typeof ssoSetup>>["db"]) =>
		(await db.select().from(oneTimeTokens)).length;

	it("stores nothing for an unknown connection or an oversized state", async () => {
		const t = await ssoSetup();
		expect((await t.call("/auth/sso/oidc/sso_missing")).status).toBe(400);
		expect((await t.call(`/auth/sso/oidc/${t.saml.id}`)).status).toBe(400);
		const long = await t.call(`/auth/sso/oidc/${t.oidc.id}?state=${"a".repeat(2000)}`);
		expect(long.status).toBe(400);
		expect(await rows(t.db)).toBe(0);
	});

	it("refuses nobody when the client IP is unknown", async () => {
		const t = await ssoSetup({ startRateLimitMax: 2 });
		const go = async () => (await t.call(`/auth/sso/oidc/${t.oidc.id}`)).status;
		expect([await go(), await go(), await go()]).toEqual([302, 302, 302]);
	});

	it("keeps the state for 600 seconds and follows the configured base URL", async () => {
		const t = await ssoSetup({}, BASE);
		const cookie = (await t.call(`/auth/sso/oidc/${t.oidc.id}`)).headers.get("set-cookie");
		expect(cookie).toContain("Max-Age=600");
		expect(cookie).toContain("Secure");
	});

	it("does not echo the expected nonce", async () => {
		const t = await ssoSetup();
		const res = await t.call(`/auth/sso/oidc/${t.oidc.id}`);
		const url = new URL(res.headers.get("location") ?? "");
		const done = await t.call(
			`/auth/sso/oidc/${t.oidc.id}/callback?code=c&state=${url.searchParams.get("state")}`,
			{ headers: { cookie: res.headers.get("set-cookie")?.split(";")[0] ?? "" } },
		);
		expect(done.status).toBe(401);
		expect(await done.text()).not.toContain(url.searchParams.get("nonce") ?? "");
	});
});
