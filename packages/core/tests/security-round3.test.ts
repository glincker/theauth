import { eq } from "drizzle-orm";
import * as jose from "jose";
import { afterEach, describe, expect, it, vi } from "vitest";
import { agentRegistration } from "../src/auth/agent-registration-plugin.js";
import { anonymousAuth } from "../src/auth/anonymous-plugin.js";
import { apiKeys } from "../src/auth/api-key-plugin.js";
import { deviceAuth } from "../src/auth/device-auth.js";
import { createOidcProviderModule } from "../src/auth/oidc-provider.js";
import { organization } from "../src/auth/organization-plugin.js";
import { passkey } from "../src/auth/passkey-plugin.js";
import { createPhoneAuthModule } from "../src/auth/phone.js";
import { rateLimit } from "../src/auth/rate-limit.js";
import { withRateLimit } from "../src/auth/rate-limit-middleware.js";
import { createRateLimiter } from "../src/auth/rate-limiter.js";
import { createSiweModule } from "../src/auth/siwe.js";
import { createSsoModule } from "../src/auth/sso.js";
import { twoFactor } from "../src/auth/totp-plugin.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { users } from "../src/db/schema.js";
import { createTheAuthHandler } from "../src/http/router.js";
import { createDbMigrationStore } from "../src/migrate/db-store.js";
import { importUsers } from "../src/migrate/import-users.js";
import { createMemoryMigrationStore } from "../src/migrate/memory-store.js";
import { supabaseParser } from "../src/migrate/sources/supabase.js";
import { createSessionManager } from "../src/session/session.js";
import { createTheAuth } from "../src/theauth.js";
import { tokenVault } from "../src/vault/plugin.js";
import { makeHarness } from "./mcp-test-harness.js";

const SECRET = "test-secret-for-security-round-3-0123456789";
const ORIGIN = "https://app.example.com";

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
	new Request(ORIGIN + path, {
		method: "POST",
		headers: { "content-type": "application/json", ...headers },
		body: JSON.stringify(body),
	});

type Plugins = NonNullable<Parameters<typeof createTheAuth>[0]["plugins"]>;

async function app(plugins: Plugins, extra: object = {}) {
	return createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		auth: { session: { secret: SECRET } },
		plugins,
		...extra,
	});
}

async function send(a: Awaited<ReturnType<typeof app>>, request: Request) {
	const res = await a.plugins.handleRequest(request);
	if (!res) throw new Error("no route");
	return res;
}

async function addUser(
	db: Awaited<ReturnType<typeof createDatabase>>,
	id: string,
	email = `${id}@corp.com`,
) {
	const now = new Date();
	await db.insert(users).values({ id, email, emailVerified: 1, createdAt: now, updatedAt: now });
}

async function freshDb() {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	return db;
}

describe("device approval", () => {
	it("shows the signed-in user the client and scope, and echoes no unenforced scope", async () => {
		const a = await app([deviceAuth({ verificationUri: `${ORIGIN}/device` })]);
		await addUser(a.db, "u1");
		const auth = { authorization: `Bearer ${(await a.auth.session.create("u1")).token}` };
		const code = await (
			await send(a, post("/auth/device/code", { client_id: "cli", scope: "profile:read" }))
		).json();

		const anonymous = await send(a, post("/auth/device/lookup", { user_code: code.user_code }));
		expect(anonymous.status).toBe(401);
		const found = await send(a, post("/auth/device/lookup", { user_code: code.user_code }, auth));
		expect(await found.json()).toEqual({ client_id: "cli", scope: "profile:read" });

		await send(a, post("/auth/device/authorize", { user_code: code.user_code }, auth));
		const token = await (
			await send(a, post("/auth/device/token", { device_code: code.device_code, client_id: "cli" }))
		).json();
		expect(token.access_token).toBeDefined();
		expect(token.scope).toBeUndefined();
	});

	it("counts wrong lookups in the attempt budget", async () => {
		const a = await app([
			deviceAuth({ verificationUri: `${ORIGIN}/device`, userCodeAttemptLimit: 2 }),
		]);
		await addUser(a.db, "u1");
		const auth = { authorization: `Bearer ${(await a.auth.session.create("u1")).token}` };
		const statuses: number[] = [];
		for (let i = 0; i < 3; i++) {
			const res = await send(a, post("/auth/device/lookup", { user_code: "BBBB-CCCC" }, auth));
			statuses.push(res.status);
		}
		expect(statuses).toEqual([400, 400, 429]);
	});

	it("refuses a client that validateClient rejects", async () => {
		const a = await app([
			deviceAuth({
				verificationUri: `${ORIGIN}/device`,
				validateClient: (clientId) => clientId === "cli",
			}),
		]);
		const bad = await send(a, post("/auth/device/code", { client_id: "other" }));
		expect(bad.status).toBe(400);
		expect((await bad.json()).error).toBe("invalid_client");
		const good = await send(a, post("/auth/device/code", { client_id: "cli" }));
		expect(good.status).toBe(200);
	});
});

async function oidc(extra: object = {}) {
	const db = await freshDb();
	const pair = await jose.generateKeyPair("RS256", { extractable: true });
	return createOidcProviderModule(
		{ issuer: ORIGIN, signingKey: pair.privateKey as CryptoKey, ...extra },
		db,
		async (sub) => ({ sub }),
	);
}

const authorizeInput = (clientId: string, redirectUri: string) => ({
	clientId,
	redirectUri,
	responseType: "code",
	scope: "openid",
	userId: "u1",
});

describe("OIDC provider", () => {
	it.each([
		"javascript:alert(1)//",
		"data:text/html,x",
		"http://evil.example/cb",
		"https://ok.example/cb#frag",
		"com.example.app:/cb",
	])("refuses the redirect URI %s", async (uri) => {
		const mod = await oidc();
		const res = await mod.registerClient({ clientName: "x", redirectUris: [uri] });
		expect(res.success).toBe(false);
	});

	it("accepts https, loopback http and an opted-in scheme", async () => {
		const mod = await oidc({ allowedRedirectSchemes: ["com.example.app"] });
		const res = await mod.registerClient({
			clientName: "x",
			redirectUris: [
				"https://ok.example/cb",
				"http://127.0.0.1:8080/cb",
				"http://[::1]/cb",
				"http://localhost:3000/cb",
				"com.example.app:/cb",
			],
		});
		expect(res.success).toBe(true);
	});

	it("needs consent or a trusted client to issue a code", async () => {
		const trusted: string[] = [];
		const mod = await oidc({ trustedClientIds: trusted });
		const uri = "https://ok.example/cb";
		const reg = await mod.registerClient({ clientName: "x", redirectUris: [uri] });
		if (!reg.success) throw new Error("register");
		const input = authorizeInput(reg.data.clientId, uri);

		const refused = await mod.authorize(input);
		expect(refused.success ? "" : refused.error.code).toBe("CONSENT_REQUIRED");
		expect((await mod.authorize({ ...input, consentGranted: true })).success).toBe(true);
		trusted.push(reg.data.clientId);
		expect((await mod.authorize(input)).success).toBe(true);
	});

	it("advertises registration only when enabled", async () => {
		expect((await oidc()).getDiscoveryDocument().registration_endpoint).toBeUndefined();
		const on = await oidc({ advertiseRegistration: true });
		expect(on.getDiscoveryDocument().registration_endpoint).toBe(`${ORIGIN}/register`);
	});
});

describe("SIWE", () => {
	const base = { domain: "app.example.com", uri: ORIGIN };

	it("throws without verifySignature unless the unsafe flag is set", () => {
		expect(() => createSiweModule(base)).toThrow(/verifySignature/);
		expect(() =>
			createSiweModule({ ...base, unsafeSkipSignatureVerification: true }),
		).not.toThrow();
	});
});

describe("IPv6 rate keys", () => {
	const limited = async (ip: (i: number) => string, config: object = {}) => {
		const a = await app(
			[
				rateLimit({ trustedHeader: "cf-connecting-ip", ...config }),
				deviceAuth({ verificationUri: `${ORIGIN}/device` }),
			],
			{ trustedProxy: { trustedHeader: "cf-connecting-ip", ...config } },
		);
		let count = 0;
		for (let i = 0; i < 40; i++) {
			const res = await send(a, post("/auth/device/code", {}, { "cf-connecting-ip": ip(i) }));
			if (res.status === 429) count++;
		}
		return count;
	};

	it("shares one budget across a /64 and across IPv4-mapped forms", async () => {
		expect(await limited((i) => `2001:db8:1:2::${(i + 1).toString(16)}`)).toBeGreaterThan(0);
		expect(
			await limited((i) => (i % 2 ? "198.51.100.7" : "::ffff:198.51.100.7")),
		).toBeGreaterThanOrEqual(30);
		expect(await limited((i) => `2001:db8:1:${(i + 1).toString(16)}::1`)).toBe(0);
	});

	it("can key each address with ipv6Subnet 128", async () => {
		const count = await limited((i) => `2001:db8:1:2::${(i + 1).toString(16)}`, {
			ipv6Subnet: 128,
		});
		expect(count).toBe(0);
	});
});

async function phone(db: Awaited<ReturnType<typeof freshDb>>, extra: object = {}) {
	let last = "";
	const mod = createPhoneAuthModule(
		{
			sendSms: async (_to: string, code: string) => {
				last = code;
			},
			...extra,
		},
		db,
		createSessionManager({ secret: SECRET }, db),
	);
	return async (number: string) => {
		await mod.sendCode(number);
		return mod.verifyCode(number, last);
	};
}

describe("phone sign-in keys", () => {
	const row = (confirmed: string | null) => ({
		id: "11111111-1111-4111-8111-111111111111",
		email: "other@evil.example",
		phone: "+14155550100",
		phone_confirmed_at: confirmed,
	});

	async function imported(confirmed: string | null) {
		const db = await freshDb();
		const parsed = supabaseParser.parse(JSON.stringify([row(confirmed)]));
		const [user] = parsed.users;
		if (!user) throw new Error("parse");
		const store = await createDbMigrationStore(db, "sqlite");
		return { db, created: await store.createUser(user, "supabase") };
	}

	it("does not let an unconfirmed imported phone claim a number", async () => {
		const { db, created } = await imported(null);
		const signIn = await phone(db);
		expect((await signIn("+14155550100"))?.user.id).not.toBe(created.id);
	});

	it("signs a confirmed imported phone in to its account", async () => {
		const { db, created } = await imported("2026-01-01T00:00:00Z");
		const signIn = await phone(db);
		expect((await signIn("+14155550100"))?.user.id).toBe(created.id);
	});

	it("ignores a phone left by an earlier import unless trustImportedPhones is set", async () => {
		const db = await freshDb();
		const now = new Date();
		await db.insert(users).values({
			id: "old",
			email: "old@evil.example",
			externalProvider: "supabase",
			metadata: { phone: "+14155550101" },
			createdAt: now,
			updatedAt: now,
		});
		const trusting = await phone(db, { trustImportedPhones: true });
		expect((await trusting("+14155550101"))?.user.id).toBe("old");
		const strict = await phone(db);
		expect((await strict("+14155550101"))?.user.id).not.toBe("old");
	});

	it("uses an unguessable placeholder address", async () => {
		const db = await freshDb();
		await addUser(db, "squatter", "14155550123@phone.local");
		const signIn = await phone(db);
		expect((await signIn("+14155550123"))?.user.id).toBeDefined();
	});
});

describe("guest upgrade", () => {
	async function upgrade(email: string) {
		const a = await app([anonymousAuth()]);
		const guest = await (await send(a, post("/auth/anonymous", {}))).json();
		const res = await send(
			a,
			post(
				"/auth/anonymous/upgrade",
				{ email },
				{
					authorization: `Bearer ${guest.sessionToken}`,
				},
			),
		);
		const rows = await a.db.select().from(users).where(eq(users.id, guest.userId));
		return { status: res.status, email: rows[0]?.email };
	}

	it("normalizes the address", async () => {
		expect(await upgrade("Boss@Corp.com")).toEqual({ status: 200, email: "boss@corp.com" });
	});

	it.each([
		"1@phone.local",
		"bob@Username.local",
		"x@theauth.anonymous",
		"nonsense",
	])("refuses %s", async (email) => {
		expect((await upgrade(email)).status).toBe(400);
	});
});

describe("SSO email domain", () => {
	afterEach(() => vi.unstubAllGlobals());

	async function login(email: string, emailVerified: boolean, config: object = {}) {
		const db = await freshDb();
		const pair = await jose.generateKeyPair("RS256", { extractable: true });
		const jwk = { ...(await jose.exportJWK(pair.publicKey)), kid: "k", alg: "RS256" };
		const issuer = "https://idp.tenant-a.example";
		const idToken = await new jose.SignJWT({ email, email_verified: emailVerified })
			.setProtectedHeader({ alg: "RS256", kid: "k" })
			.setIssuer(issuer)
			.setAudience("cid")
			.setSubject("s")
			.setIssuedAt()
			.setExpirationTime("5m")
			.sign(pair.privateKey);
		vi.stubGlobal("fetch", async (input: string | URL | Request) => {
			const url = input instanceof Request ? input.url : String(input);
			const body = url.includes("openid-configuration")
				? {
						issuer,
						authorization_endpoint: `${issuer}/a`,
						token_endpoint: `${issuer}/t`,
						jwks_uri: `${issuer}/j`,
					}
				: url.endsWith("/j")
					? { keys: [jwk] }
					: { access_token: "x", id_token: idToken };
			return new Response(JSON.stringify(body));
		});
		const mod = createSsoModule(
			{
				oidc: [
					{
						id: "a",
						name: "A",
						issuer,
						clientId: "cid",
						clientSecret: "dummy",
						callbackUrl: `${ORIGIN}/cb`,
					},
				],
				...config,
			},
			db,
		);
		const conn = await mod.createConnection({
			orgId: "orgA",
			providerId: "a",
			type: "oidc",
			domain: "tenant-a.example",
		});
		return mod.handleOidcCallback(conn.id, "code");
	}

	it("refuses an address outside the connection domain", async () => {
		await expect(login("ceo@tenant-b.example", true)).rejects.toMatchObject({
			code: "SSO_EMAIL_DOMAIN_MISMATCH",
		});
	});

	it("reports emailVerified", async () => {
		expect((await login("A@Tenant-A.example", true)).user.emailVerified).toBe(true);
		expect((await login("a@tenant-a.example", false)).user.emailVerified).toBe(false);
	});

	it("allows any domain only when opted in", async () => {
		const res = await login("ceo@tenant-b.example", true, { allowAnyEmailDomain: true });
		expect(res.user.email).toBe("ceo@tenant-b.example");
	});
});

describe("lasting credentials", () => {
	const build = () =>
		app(
			[
				apiKeys({ defaultExpiryDays: 30 }),
				passkey({ rpName: "x", rpId: "app.example.com", origin: ORIGIN }),
				twoFactor(),
			],
			{ passkey: { rpName: "x", rpId: "app.example.com", origin: ORIGIN }, totp: {}, apiKeys: {} },
		);

	async function impersonating(a: Awaited<ReturnType<typeof build>>) {
		await addUser(a.db, "target");
		const { token } = await a.auth.session.create("target", {
			sessionType: "impersonation",
			impersonationExpiresAt: new Date(Date.now() + 3.6e6).toISOString(),
		});
		return { authorization: `Bearer ${token}` };
	}

	it("refuses them to an impersonation session, on plugin routes", async () => {
		const a = await build();
		const auth = await impersonating(a);
		for (const [path, body] of [
			["/auth/api-keys", { name: "k", permissions: [] }],
			["/auth/api-keys/any/rotate", {}],
			["/auth/passkey/register/options", {}],
			["/auth/passkey/register/verify", { response: {} }],
			["/auth/2fa/enroll", {}],
			["/auth/2fa/verify", { code: "000000" }],
		] as const) {
			const res = await send(a, post(path, body, auth));
			expect(res.status, path).toBe(403);
		}
	});

	it("refuses them to an impersonation session, on module handlers", async () => {
		const a = await build();
		const auth = await impersonating(a);
		const calls = [
			a.apiKeys?.handleRequest(
				post("/auth/api-keys", { userId: "target", name: "k", permissions: [] }, auth),
			),
			a.passkey?.handleRequest(post("/auth/passkey/register/options", { userName: "t" }, auth)),
			a.totp?.handleRequest(post("/auth/2fa/setup", {}, auth)),
			a.totp?.handleRequest(post("/auth/2fa/enable", { code: "000000" }, auth)),
		];
		for (const call of calls) expect((await call)?.status).toBe(403);
	});

	it("refuses an API key with an invalid expiry", async () => {
		const a = await build();
		await addUser(a.db, "u1");
		const auth = { authorization: `Bearer ${(await a.auth.session.create("u1")).token}` };
		const body = { name: "k", permissions: [], expiresAt: "never" };
		expect((await send(a, post("/auth/api-keys", body, auth))).status).toBe(400);
		const viaModule = await a.apiKeys?.handleRequest(
			post("/auth/api-keys", { ...body, userId: "u1" }, auth),
		);
		expect(viaModule?.status).toBe(400);
	});
});

describe("imports made by an earlier release", () => {
	const EXTERNAL = "11111111-1111-4111-8111-111111111111";
	const exportRow = (phone: string, confirmed: string | null = "2026-01-01T00:00:00Z") =>
		JSON.stringify([{ id: EXTERNAL, email: "u@x.example", phone, phone_confirmed_at: confirmed }]);

	async function oldImport(source: string | null) {
		const db = await freshDb();
		const now = new Date();
		await db.insert(users).values({
			id: "old",
			email: "u@x.example",
			name: "Kept",
			externalId: EXTERNAL,
			externalProvider: source,
			metadata: { user_metadata: {}, app_metadata: {}, phone: "+14155550100", note: "host" },
			createdAt: now,
			updatedAt: now,
		});
		return { db, store: await createDbMigrationStore(db, "sqlite") };
	}

	const run = async (
		store: Awaited<ReturnType<typeof createDbMigrationStore>>,
		stream: string,
		dryRun = false,
	) => {
		const res = await importUsers({ source: "supabase", stream, store, dryRun });
		if (!res.success) throw new Error("import failed");
		return res.data.diff[0];
	};

	it.each([
		"supabase",
		null,
	])("re-import writes only the phone keys (source %s)", async (source) => {
		const { db, store } = await oldImport(source);
		expect(await run(store, exportRow("14155550100"), true)).toMatchObject({
			action: "update",
			reason: "PHONE_KEYS",
		});
		expect((await db.select().from(users))[0]?.metadata).not.toHaveProperty("verifiedPhone");

		expect((await run(store, exportRow("14155550100")))?.action).toBe("update");
		const [row] = await db.select().from(users);
		expect(row).toMatchObject({ name: "Kept", externalProvider: source });
		expect(row?.metadata).toMatchObject({ verifiedPhone: "+14155550100", note: "host" });
		expect((await run(store, exportRow("14155550100")))?.action).toBe("skip");
		const signIn = await phone(db);
		expect((await signIn("+14155550100"))?.user.id).toBe("old");
	});

	it("re-import takes the sign-in key off an unconfirmed number", async () => {
		const { db, store } = await oldImport("supabase");
		await run(store, exportRow("14155550100", null));
		const [row] = await db.select().from(users);
		expect(row?.metadata).toMatchObject({ unconfirmedPhone: "+14155550100" });
		expect(row?.metadata).not.toHaveProperty("phone");
	});

	it("does not trust the phone of an import that adopted an account", async () => {
		const { db } = await oldImport(null);
		const signIn = await phone(db);
		expect((await signIn("+14155550100"))?.user.id).not.toBe("old");
	});

	it("matches a number an earlier import stored without the plus", async () => {
		const { db } = await oldImport("supabase");
		await db
			.update(users)
			.set({ metadata: { phone: "14155550100" } })
			.where(eq(users.id, "old"));
		const signIn = await phone(db, { trustImportedPhones: true });
		expect((await signIn("+14155550100"))?.user.id).toBe("old");
	});
});

describe("impersonation, other routes", () => {
	const impersonation = () => ({
		sessionType: "impersonation",
		impersonationExpiresAt: new Date(Date.now() + 3.6e6).toISOString(),
	});

	it("may not rotate an agent token", async () => {
		const a = await app([]);
		await createTables(a.db, "sqlite");
		await addUser(a.db, "target");
		const agent = await a.agent.create({
			ownerId: "target",
			name: "bot",
			type: "autonomous",
			permissions: [],
		});
		const { token } = await a.auth.session.create("target", impersonation());
		const res = await createTheAuthHandler(a)(
			post(`/api/theauth/agents/${agent.id}/rotate`, {}, { authorization: `Bearer ${token}` }),
		);
		expect(res.status).toBe(403);
	});

	it.each([
		"/agents",
		"/devices",
		"/devices/enrollment-tokens",
		"/devices/any/credentials",
		"/devices/any/spiffe",
	])("may not get a lasting secret from POST %s", async (path) => {
		const a = await app([]);
		await createTables(a.db, "sqlite");
		await addUser(a.db, "target");
		const call = async (metadata?: Record<string, unknown>) => {
			const { token } = await a.auth.session.create("target", metadata);
			const body = { ownerId: "target", name: "bot", type: "autonomous", permissions: [] };
			const auth = { authorization: `Bearer ${token}` };
			return (await createTheAuthHandler(a)(post(`/api/theauth${path}`, body, auth))).status;
		};
		expect(await call(impersonation())).toBe(403);
		expect(await call()).not.toBe(403);
	});

	it("may not change the username", async () => {
		const a = await app([], { username: {} });
		const signUp = await a.username?.signUp({
			username: "victim",
			password: "Str0ng-pass-phrase!",
		});
		if (!signUp) throw new Error("sign-up");
		const { token } = await a.auth.session.create(signUp.user.id, impersonation());
		const res = await a.username?.handleRequest(
			post(
				"/auth/username/change-username",
				{ newUsername: "taken" },
				{ authorization: `Bearer ${token}` },
			),
		);
		expect(res?.status).toBe(403);
	});
});

describe("withRateLimit", () => {
	it("honors its own ipv6Subnet", async () => {
		const handler = withRateLimit(
			async () => new Response("ok"),
			createRateLimiter({ max: 1, window: 60 }),
			{ trustedHeader: "cf-connecting-ip", ipv6Subnet: 128 },
		);
		const hit = async (ip: string) =>
			(await handler(post("/x", {}, { "cf-connecting-ip": ip }), {} as never)).status;
		expect([await hit("2001:db8::1"), await hit("2001:db8::2")]).toEqual([200, 200]);
	});
});

describe("impersonation, grants", () => {
	const impersonation = () => ({
		sessionType: "impersonation",
		impersonationExpiresAt: new Date(Date.now() + 3.6e6).toISOString(),
	});

	async function bearer(a: Awaited<ReturnType<typeof app>>, metadata?: Record<string, unknown>) {
		const { token } = await a.auth.session.create("target", metadata);
		return { authorization: `Bearer ${token}` };
	}

	async function ready(plugins: Plugins = [], extra: object = {}) {
		const a = await app(plugins, extra);
		await createTables(a.db, "sqlite");
		await addUser(a.db, "target");
		return a;
	}

	it("may not mint an agent registration token", async () => {
		const read = [{ resource: "mcp:x", actions: ["read"] }];
		const a = await ready([agentRegistration({ grantablePermissions: read })]);
		const mint = async (metadata?: Record<string, unknown>) =>
			send(
				a,
				post("/auth/agent-registration/tokens", { permissions: read }, await bearer(a, metadata)),
			);
		expect((await mint(impersonation())).status).toBe(403);
		expect((await mint()).status).toBe(201);
	});

	it.each([
		"/auth/vault/connect/start",
		"/auth/vault/consents",
	])("may not use POST %s", async (path) => {
		const a = await ready(
			[
				tokenVault({
					keys: { keys: { k1: btoa("k".repeat(32)) }, activeKeyId: "k1" },
					providers: {},
				}),
			],
			{ secondaryStorage: "memory" },
		);
		const call = async (metadata?: Record<string, unknown>) =>
			(await send(a, post(path, {}, await bearer(a, metadata)))).status;
		expect(await call(impersonation())).toBe(403);
		expect(await call()).not.toBe(403);
	});

	it.each([
		["PATCH", "/agents/any"],
		["PATCH", "/devices/any"],
		["POST", "/delegations"],
		["GET", "/mcp/authorize"],
	])("may not use %s %s", async (method, path) => {
		const a = await ready();
		const handler = createTheAuthHandler(a, { mcp: makeHarness().mcp });
		const call = async (metadata?: Record<string, unknown>) => {
			const headers = { "content-type": "application/json", ...(await bearer(a, metadata)) };
			const init = method === "GET" ? {} : { body: "{}" };
			const url = `${ORIGIN}/api/theauth${path}`;
			return (await handler(new Request(url, { method, headers, ...init }))).status;
		};
		expect(await call(impersonation())).toBe(403);
		expect(await call()).not.toBe(403);
	});
});

describe("imported rows and phone ownership", () => {
	const EXTERNAL = "22222222-2222-4222-8222-222222222222";
	const NUMBER = "+14155550100";
	const stream = (confirmed: string | null) =>
		JSON.stringify([
			{ id: EXTERNAL, email: "u@x.example", phone: "14155550100", phone_confirmed_at: confirmed },
		]);

	async function seed(source: string | null, metadata: Record<string, unknown>) {
		const db = await freshDb();
		const now = new Date();
		await db.insert(users).values({
			id: "row",
			email: "u@x.example",
			externalId: EXTERNAL,
			externalProvider: source,
			metadata,
			createdAt: now,
			updatedAt: now,
		});
		return db;
	}

	const run = async (
		db: Awaited<ReturnType<typeof freshDb>>,
		confirmed: string | null,
		onConflict: "skip" | "update" = "skip",
	) => {
		const store = await createDbMigrationStore(db, "sqlite");
		const res = await importUsers({
			source: "supabase",
			stream: stream(confirmed),
			store,
			dryRun: false,
			onConflict,
		});
		if (!res.success) throw new Error("import failed");
		return res.data.diff[0];
	};

	const old = { user_metadata: {}, app_metadata: {}, phone: NUMBER };

	it.each([
		"oauth:github",
		"google",
		"scim",
	])("treats an adopted %s account as imported", async (source) => {
		const db = await seed(source, old);
		const signIn = await phone(db);
		expect((await signIn(NUMBER))?.user.id).not.toBe("row");

		const repaired = await seed(source, old);
		expect((await run(repaired, null))?.reason).toBe("PHONE_KEYS");
		const [row] = await repaired.select().from(users);
		expect(row?.metadata).not.toHaveProperty("phone");
	});

	it.each([
		"skip",
		"update",
	] as const)("never overwrites a verified number (%s)", async (onConflict) => {
		const kept = "+14155550999";
		const db = await seed("supabase", { user_metadata: {}, phone: kept, verifiedPhone: kept });
		await run(db, "2024-01-01T00:00:00Z", onConflict);
		const [row] = await db.select().from(users);
		expect(row?.metadata).toMatchObject({ phone: kept, verifiedPhone: kept });
	});

	it("keeps a verified number on an account the import adopts", async () => {
		const kept = "+14155550999";
		const db = await seed(null, { phone: kept, verifiedPhone: kept });
		await db.update(users).set({ externalId: null }).where(eq(users.id, "row"));
		await run(db, "2024-01-01T00:00:00Z", "update");
		const [row] = await db.select().from(users);
		expect(row?.metadata).toMatchObject({ verifiedPhone: kept });
	});

	it("reports a number another account holds", async () => {
		const db = await seed("supabase", old);
		const signIn = await phone(db);
		const other = (await signIn(NUMBER))?.user.id;
		expect(await run(db, "2024-01-01T00:00:00Z")).toMatchObject({
			action: "conflict",
			reason: "PHONE_IN_USE",
		});
		expect((await signIn(NUMBER))?.user.id).toBe(other);
	});

	it("does not give an imported new user a number another account holds", async () => {
		const db = await freshDb();
		const signIn = await phone(db);
		const holder = (await signIn(NUMBER))?.user.id;
		expect(await run(db, "2024-01-01T00:00:00Z")).toMatchObject({
			action: "create",
			reason: "PHONE_IN_USE",
		});
		expect((await signIn(NUMBER))?.user.id).toBe(holder);
	});
});

describe("impersonation, organizations and accounts", () => {
	const impersonation = () => ({
		sessionType: "impersonation",
		impersonationExpiresAt: new Date(Date.now() + 3.6e6).toISOString(),
	});
	type App = Awaited<ReturnType<typeof app>>;

	async function request(
		a: App,
		method: string,
		path: string,
		userId: string,
		metadata?: Record<string, unknown>,
	) {
		const { token } = await a.auth.session.create(userId, metadata);
		return new Request(ORIGIN + path, {
			method,
			headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
			...(method !== "GET" && { body: JSON.stringify({ name: "n", slug: "s", role: "admin" }) }),
		});
	}

	async function ready(plugins: Plugins = [], extra: object = {}) {
		const a = await app(plugins, extra);
		await createTables(a.db, "sqlite");
		await addUser(a.db, "target");
		return a;
	}

	const routes = [
		["POST", "/auth/org/create"],
		["POST", "/auth/org/any/invite"],
		["PATCH", "/auth/org/any/members/u2"],
	] as const;

	it.each(routes)("may not use the plugin route %s %s", async (method, path) => {
		const a = await ready([organization()]);
		const res = await send(a, await request(a, method, path, "target", impersonation()));
		expect(res.status).toBe(403);
		expect(await res.json()).toEqual({ error: "Not allowed while impersonating" });
	});

	it.each([
		["POST", "/auth/org"],
		["POST", "/auth/org/any/invite"],
		["POST", "/auth/org/any/members"],
		["POST", "/auth/org/any/roles"],
		["PATCH", "/auth/org/any/members/u2"],
		["POST", "/auth/org/invite/any/accept"],
	])("may not use the module handler %s %s", async (method, path) => {
		const a = await ready([], { org: {} });
		const req = await request(a, method, path, "target", impersonation());
		const res = await a.org?.handleRequest(req);
		expect(res?.status).toBe(403);
		expect(await res?.json()).toEqual({ error: "Not allowed while impersonating" });
	});

	it("still lets an impersonation session read organizations", async () => {
		const a = await ready([], { org: {} });
		const req = await request(a, "GET", "/auth/org/user/target", "target", impersonation());
		expect((await a.org?.handleRequest(req))?.status).toBe(200);
	});

	it("may not upgrade a guest it impersonates", async () => {
		const a = await ready([anonymousAuth()]);
		const guest = await (await send(a, post("/auth/anonymous", {}))).json();
		const { token } = await a.auth.session.create(guest.userId, impersonation());
		const res = await send(
			a,
			post(
				"/auth/anonymous/upgrade",
				{ email: "taken@corp.com" },
				{ authorization: `Bearer ${token}` },
			),
		);
		expect(res.status).toBe(403);
	});

	it.each(["resume", "bundle"])("may not POST /devices/:id/%s", async (action) => {
		const a = await ready();
		const handler = createTheAuthHandler(a);
		const path = `/api/theauth/devices/any/${action}`;
		const call = async (metadata?: Record<string, unknown>) =>
			(await handler(await request(a, "POST", path, "target", metadata))).status;
		expect(await call(impersonation())).toBe(403);
		expect(await call()).not.toBe(403);
	});
});

describe("adoption and re-import details", () => {
	const EXTERNAL = "33333333-3333-4333-8333-333333333333";
	const NUMBER = "+14155550123";
	const record = (phoneNumber: string) => ({
		id: EXTERNAL,
		email: "u@x.example",
		phone: phoneNumber,
		phone_confirmed_at: "2026-01-01T00:00:00Z",
	});

	it("keeps a native number when the import adopts the account by email", async () => {
		const db = await freshDb();
		const now = new Date();
		await db.insert(users).values({
			id: "native",
			email: "u@x.example",
			metadata: { phone: NUMBER },
			createdAt: now,
			updatedAt: now,
		});
		const store = await createDbMigrationStore(db, "sqlite");
		const stream = JSON.stringify([record("14155550999")]);
		await importUsers({ source: "supabase", stream, store, dryRun: false, onConflict: "update" });
		const signIn = await phone(db);
		expect((await signIn(NUMBER))?.user.id).toBe("native");
	});

	it("keeps it in the memory store too", async () => {
		const store = createMemoryMigrationStore();
		const base = { externalId: EXTERNAL, emailVerified: true, name: null, linkedAccounts: [] };
		const { id } = await store.createUser(
			{ ...base, email: "u@x.example", metadata: { phone: NUMBER } },
			"manual",
		);
		await store.updateUser(id, { ...base, email: "u@x.example", metadata: { user_metadata: {} } });
		expect(store.users.get(id)?.imported.metadata).toMatchObject({ verifiedPhone: NUMBER });
	});

	it("does not report a taken number for an account that keeps its own", async () => {
		const db = await freshDb();
		const now = new Date();
		const row = { createdAt: now, updatedAt: now };
		await db.insert(users).values({
			...row,
			id: "mine",
			email: "u@x.example",
			externalId: EXTERNAL,
			externalProvider: "supabase",
			metadata: { verifiedPhone: "+14155550777" },
		});
		await db
			.insert(users)
			.values({ ...row, id: "holder", email: "h@x.example", metadata: { verifiedPhone: NUMBER } });
		const store = await createDbMigrationStore(db, "sqlite");
		const stream = JSON.stringify([record(NUMBER)]);
		const res = await importUsers({ source: "supabase", stream, store, dryRun: false });
		expect(res.success && res.data.diff[0]).toMatchObject({
			action: "skip",
			reason: "ALREADY_IMPORTED",
		});
	});

	it("guards a lower case patch on the organization handler", async () => {
		const a = await app([], { org: {} });
		await createTables(a.db, "sqlite");
		await addUser(a.db, "target");
		const { token } = await a.auth.session.create("target", {
			sessionType: "impersonation",
			impersonationExpiresAt: new Date(Date.now() + 3.6e6).toISOString(),
		});
		const res = await a.org?.handleRequest(
			new Request(`${ORIGIN}/auth/org/any/members/u2`, {
				method: "patch",
				headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
				body: JSON.stringify({ role: "admin" }),
			}),
		);
		expect(res?.status).toBe(403);
		expect(await res?.json()).toEqual({ error: "Not allowed while impersonating" });
	});
});

describe("adopting a row whose native number another account holds", () => {
	const NUMBER = "+14155550144";
	const EXTERNAL = "44444444-4444-4444-8444-444444444444";
	const base = { externalId: EXTERNAL, emailVerified: true, name: null, linkedAccounts: [] };
	const stream = JSON.stringify([
		{
			id: EXTERNAL,
			email: "a@x.example",
			phone: "14155550999",
			phone_confirmed_at: "2026-01-01T00:00:00Z",
		},
	]);

	async function seeded() {
		const db = await freshDb();
		const now = new Date();
		const row = { createdAt: now, updatedAt: now };
		await db
			.insert(users)
			.values({ ...row, id: "a", email: "a@x.example", metadata: { phone: NUMBER } });
		await db
			.insert(users)
			.values({ ...row, id: "b", email: "b@x.example", metadata: { verifiedPhone: NUMBER } });
		return db;
	}

	it.each([true, false])("reports a conflict and leaves it alone (dry run %s)", async (dryRun) => {
		const db = await seeded();
		const store = await createDbMigrationStore(db, "sqlite");
		const res = await importUsers({
			source: "supabase",
			stream,
			store,
			dryRun,
			onConflict: "update",
		});
		expect(res.success && res.data.diff[0]).toMatchObject({
			action: "conflict",
			reason: "PHONE_IN_USE",
		});
		const [row] = await db.select().from(users).where(eq(users.id, "a"));
		expect(row?.metadata).toEqual({ phone: NUMBER });
		expect((await (await phone(db))(NUMBER))?.user.id).toBe("b");
	});

	it("does not verify it through a direct update either", async () => {
		const db = await seeded();
		const store = await createDbMigrationStore(db, "sqlite");
		await store.updateUser("a", { ...base, email: "a@x.example", metadata: { user_metadata: {} } });
		expect((await (await phone(db))(NUMBER))?.user.id).toBe("b");
	});

	it("does the same with the memory store", async () => {
		const store = createMemoryMigrationStore();
		const a = await store.createUser(
			{ ...base, externalId: "x", email: "a@x.example", metadata: { phone: NUMBER } },
			"manual",
		);
		await store.createUser(
			{ ...base, externalId: "y", email: "b@x.example", metadata: { verifiedPhone: NUMBER } },
			"manual",
		);
		const res = await importUsers({
			source: "supabase",
			stream,
			store,
			dryRun: false,
			onConflict: "update",
		});
		expect(res.success && res.data.diff[0]).toMatchObject({ reason: "PHONE_IN_USE" });
		expect(store.users.get(a.id)?.imported.metadata).toEqual({ phone: NUMBER });
		await store.updateUser(a.id, { ...base, email: "a@x.example", metadata: {} });
		expect(store.users.get(a.id)?.imported.metadata).not.toHaveProperty("verifiedPhone");
	});
});
