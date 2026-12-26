import { eq } from "drizzle-orm";
import * as jose from "jose";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createAdminModule } from "../src/auth/admin.js";
import { createApiKeyManagerModule } from "../src/auth/api-key-manager.js";
import { createEmailOtpModule } from "../src/auth/email-otp.js";
import { emailOtp } from "../src/auth/email-otp-plugin.js";
import { magicLink } from "../src/auth/magic-link-plugin.js";
import { deriveCodeChallenge } from "../src/auth/oauth/pkce.js";
import type { OAuthProvider } from "../src/auth/oauth/types.js";
import { createOAuthProxyModule } from "../src/auth/oauth-proxy.js";
import { createOidcProviderModule } from "../src/auth/oidc-provider.js";
import { createOtpService } from "../src/auth/otp.js";
import { createPolarModule } from "../src/auth/polar.js";
import { stripe } from "../src/auth/stripe-plugin.js";
import { createTotpModule } from "../src/auth/totp.js";
import type { Database } from "../src/db/database.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { oidcRefreshTokens, users } from "../src/db/schema.js";
import type { PluginContext, PluginEndpoint } from "../src/plugin/types.js";
import { createSessionManager } from "../src/session/session.js";
import { createWebhookModule, verifyWebhookSignature } from "../src/webhooks/webhook.js";
import { totpCode } from "./totp-code.js";

const SECRET = "test-session-secret-that-is-at-least-32-chars!!";

async function freshDb(): Promise<Database> {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	return db;
}

async function addUser(db: Database, id = "u1"): Promise<string> {
	const now = new Date();
	await db.insert(users).values({ id, email: `${id}@example.com`, createdAt: now, updatedAt: now });
	return id;
}

const wrong = (code: string): string => (code === "000000" ? "111111" : "000000");

describe("code guess budgets", () => {
	it("keeps the OTP count across resends", async () => {
		let sent = "";
		const otp = createOtpService({
			senders: {
				email: {
					send: async (m) => {
						sent = m.code;
					},
				},
			},
			maxAttempts: 3,
			resendCooldownSeconds: 0,
		});
		const id = { purpose: "sign-in" as const, identifier: "a@example.com" };
		const results: string[] = [];
		for (let i = 0; i < 3; i++) {
			await otp.send({ ...id, channel: "email" });
			const r = await otp.verify({ ...id, code: wrong(sent) });
			results.push(r.success ? "ok" : r.error.code);
		}
		expect(results).toEqual(["OTP_INVALID", "OTP_INVALID", "OTP_LOCKED"]);
	});

	it("limits parallel OTP guesses and accepts a code once", async () => {
		let sent = "";
		const otp = createOtpService({
			senders: {
				email: {
					send: async (m) => {
						sent = m.code;
					},
				},
			},
			maxAttempts: 3,
		});
		const id = { purpose: "sign-in" as const, identifier: "b@example.com" };
		await otp.send({ ...id, channel: "email" });
		const good = await Promise.all([0, 1].map(() => otp.verify({ ...id, code: sent })));
		expect(good.filter((r) => r.success)).toHaveLength(1);

		await otp.send({ ...id, identifier: "c@example.com", channel: "email" });
		const c = { ...id, identifier: "c@example.com" };
		await Promise.all([1, 2, 3, 4, 5].map(() => otp.verify({ ...c, code: wrong(sent) })));
		expect((await otp.verify({ ...c, code: sent })).success).toBe(false);
	});

	it("keeps an email OTP budget per address", async () => {
		const db = await freshDb();
		const sessions = createSessionManager({ secret: SECRET }, db);
		let sent = "";
		const mod = createEmailOtpModule(
			{
				sendOtp: async (_e, c) => {
					sent = c;
				},
				attemptLimit: { max: 3, window: 60 },
			},
			db,
			sessions,
		);
		for (let i = 0; i < 3; i++) {
			await mod.sendCode("a@example.com");
			await mod.verifyCode("a@example.com", wrong(sent));
		}
		await mod.sendCode("a@example.com");
		expect(await mod.verifyCode("a@example.com", sent)).toBeNull();
	});
});

describe("TOTP single use", () => {
	beforeEach(() => vi.useRealTimers());

	it("accepts a time step once and a backup code once", async () => {
		const db = await freshDb();
		const userId = await addUser(db);
		const totp = createTotpModule({}, db);
		const { secret, backupCodes } = await totp.setup(userId);
		await totp.enable(userId, await totpCode(secret, 30));

		const code = await totpCode(secret);
		expect((await totp.verify(userId, code)).valid).toBe(true);
		expect((await totp.verify(userId, code)).valid).toBe(false);

		const backup = backupCodes[0] ?? "";
		const both = await Promise.all([totp.verify(userId, backup), totp.verify(userId, backup)]);
		expect(both.filter((r) => r.valid)).toHaveLength(1);
	});
});

describe("credentials of a banned user", () => {
	it("stops API keys and OIDC refresh tokens", async () => {
		const db = await freshDb();
		const userId = await addUser(db);
		const keys = createApiKeyManagerModule({}, db);
		const { key } = await keys.create({ userId, name: "k", permissions: ["*"] });
		const { privateKey } = await jose.generateKeyPair("RS256", { extractable: true });
		const oidc = createOidcProviderModule(
			{ issuer: "https://id.example.com", signingKey: privateKey, requireConsent: false },
			db,
			async (sub) => ({ sub }),
		);
		const client = await oidc.registerClient({
			clientName: "c",
			redirectUris: ["https://app.example.com/cb"],
		});
		if (!client.success) throw new Error("register");
		const auth = await oidc.authorize({
			clientId: client.data.clientId,
			redirectUri: "https://app.example.com/cb",
			responseType: "code",
			scope: "openid",
			userId,
		});
		if (!auth.success) throw new Error("authorize");
		const creds = {
			clientId: client.data.clientId,
			clientSecret: client.data.clientSecret ?? "",
		};
		const tokens = await oidc.exchangeToken({
			grantType: "authorization_code",
			code: auth.data.code,
			redirectUri: "https://app.example.com/cb",
			...creds,
		});
		if (!tokens.success) throw new Error("exchange");

		await createAdminModule({}, db, null).banUser(userId);

		expect(await keys.validate(key)).toBeNull();
		const refreshed = await oidc.exchangeToken({
			grantType: "refresh_token",
			refreshToken: tokens.data.refreshToken,
			...creds,
		});
		expect(refreshed.success).toBe(false);
		const rows = await db
			.select()
			.from(oidcRefreshTokens)
			.where(eq(oidcRefreshTokens.userId, userId));
		expect(rows.every((r) => r.revoked)).toBe(true);
	});

	it("limits scopes to the client and refuses an ID token as access token", async () => {
		const db = await freshDb();
		const userId = await addUser(db);
		const { privateKey } = await jose.generateKeyPair("RS256", { extractable: true });
		const oidc = createOidcProviderModule(
			{ issuer: "https://id.example.com", signingKey: privateKey, requireConsent: false },
			db,
			async (sub) => ({ sub }),
		);
		const client = await oidc.registerClient({
			clientName: "c",
			redirectUris: ["https://app.example.com/cb"],
			scopes: ["openid"],
		});
		if (!client.success) throw new Error("register");
		const base = {
			clientId: client.data.clientId,
			redirectUri: "https://app.example.com/cb",
			responseType: "code" as const,
			userId,
		};
		expect((await oidc.authorize({ ...base, scope: "openid email" })).success).toBe(false);

		const auth = await oidc.authorize({ ...base, scope: "openid" });
		if (!auth.success) throw new Error("authorize");
		const tokens = await oidc.exchangeToken({
			grantType: "authorization_code",
			code: auth.data.code,
			redirectUri: base.redirectUri,
			clientId: base.clientId,
			clientSecret: client.data.clientSecret ?? "",
		});
		if (!tokens.success) throw new Error("exchange");
		expect((await oidc.validateAccessToken(tokens.data.accessToken)).success).toBe(true);
		expect((await oidc.validateAccessToken(tokens.data.idToken)).success).toBe(false);
	});
});

describe("OAuth proxy delivery", () => {
	const provider: OAuthProvider = {
		id: "p",
		name: "P",
		authorizationUrl: "https://p.example.com/authorize",
		tokenUrl: "https://p.example.com/token",
		userInfoUrl: "https://p.example.com/userinfo",
		scopes: [],
		getAuthorizationUrl: async (state: string) => `https://p.example.com/?state=${state}`,
		exchangeCode: async () => ({ accessToken: "provider-access", tokenType: "Bearer", raw: {} }),
		getUserInfo: async () => ({ id: "1", email: "a@example.com", raw: {} }),
	};

	it("releases tokens only to the holder of the code verifier", async () => {
		const proxy = createOAuthProxyModule(
			{ allowedRedirectUris: ["myapp://cb"] },
			{ p: provider },
			"https://auth.example.com",
		);
		await expect(proxy.startFlow("p", "myapp://cb")).rejects.toThrow();
		const verifier = "v".repeat(43);
		const challenge = await deriveCodeChallenge(verifier);
		const a = await proxy.startFlow("p", "myapp://cb", undefined, challenge);
		const { redirectUrl } = await proxy.handleCallback("c", a.proxyState);
		expect(redirectUrl).not.toContain("provider-access");
		const code = new URL(redirectUrl).searchParams.get("code") ?? "";
		expect((await proxy.exchangeCode(code, verifier)).accessToken).toBe("provider-access");
		await expect(proxy.exchangeCode(code, verifier)).rejects.toThrow();
	});
});

async function endpoints(
	plugin: { init?: (ctx: PluginContext) => Promise<unknown> },
	ctx: Partial<PluginContext>,
): Promise<Map<string, PluginEndpoint>> {
	const found = new Map<string, PluginEndpoint>();
	await plugin.init?.({
		...ctx,
		addEndpoint: (e: PluginEndpoint) => void found.set(e.path, e),
		addMigration: () => {},
	} as unknown as PluginContext);
	return found;
}

describe("plugin user creation and checkout", () => {
	it("runs database hooks in the magic link and email OTP plugins", async () => {
		const db = await freshDb();
		const sessionManager = createSessionManager({ secret: SECRET }, db);
		const before = vi.fn(async () => false as const);
		const ctx = {
			db,
			sessionManager,
			config: {
				databaseHooks: { user: { create: { before } } },
			} as unknown as PluginContext["config"],
		};
		for (const [plugin, path] of [
			[magicLink({ appUrl: "https://a.example.com", sendMagicLink: async () => {} }), "magic-link"],
			[emailOtp({ sendOtp: async () => {} }), "email-otp"],
		] as const) {
			const eps = await endpoints(plugin, ctx);
			if (path === "magic-link") {
				await eps.get("/auth/magic-link/send")?.handler(
					new Request("https://a.example.com/auth/magic-link/send", {
						method: "POST",
						body: JSON.stringify({ email: "h@example.com" }),
					}),
					{} as never,
				);
			}
		}
		expect(before).toHaveBeenCalled();
		expect(await db.select().from(users)).toHaveLength(0);
	});

	it("limits checkout to configured prices and ignores a caller trial", async () => {
		const db = await freshDb();
		const userId = await addUser(db);
		await db.update(users).set({ stripeCustomerId: "cus_1" }).where(eq(users.id, userId));
		const sent: string[] = [];
		vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
			sent.push(String(init.body));
			return new Response(JSON.stringify({ id: "cs_1", url: "https://s.example.com" }));
		});
		const eps = await endpoints(
			stripe({ secretKey: "sk_test_x", webhookSecret: "whsec_x", allowedPriceIds: ["price_ok"] }),
			{ db, config: {} as PluginContext["config"] },
		);
		const call = (priceId: string) =>
			eps.get("/auth/stripe/checkout")?.handler(
				new Request("https://a.example.com/auth/stripe/checkout", {
					method: "POST",
					body: JSON.stringify({ priceId, trialDays: 700 }),
				}),
				{ getUser: async () => ({ id: userId }) } as never,
			);
		expect((await call("price_other"))?.status).toBe(403);
		expect((await call("price_ok"))?.status).toBe(200);
		expect(sent).toHaveLength(1);
		expect(sent[0]).not.toContain("trial_period_days");
		vi.unstubAllGlobals();
	});
});

describe("webhook replay", () => {
	it("processes a Polar delivery once", async () => {
		const db = await freshDb();
		const onChange = vi.fn(async () => {});
		const polar = createPolarModule(
			{ accessToken: "t", webhookSecret: "s", onSubscriptionChange: onChange },
			db,
		);
		const body = JSON.stringify({ type: "other", data: {} });
		const key = await crypto.subtle.importKey(
			"raw",
			new TextEncoder().encode("s"),
			{ name: "HMAC", hash: "SHA-256" },
			false,
			["sign"],
		);
		const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
		const hex = Array.from(new Uint8Array(mac), (b) => b.toString(16).padStart(2, "0")).join("");
		const send = () =>
			polar.handleWebhook(
				new Request("https://a.example.com/auth/polar/webhook", {
					method: "POST",
					headers: { "webhook-signature": `sha256=${hex}` },
					body,
				}),
			);
		expect(await (await send()).json()).toEqual({ received: true });
		expect(await (await send()).json()).toEqual({ received: true, duplicate: true });
	});

	it("rejects an old delivery when the timestamp is checked", async () => {
		const headers: Record<string, string>[] = [];
		vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
			headers.push(init.headers as Record<string, string>);
			return new Response("ok");
		});
		const hooks = createWebhookModule({ secret: "s" });
		const sub = await hooks.subscribe("https://r.example.com", ["auth.login"]);
		vi.useFakeTimers({ toFake: ["Date"] });
		vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
		await hooks.test(sub.id);
		const h = headers[0] ?? {};
		const timestamp = h["x-theauth-timestamp"] ?? "";
		const signature = h["x-theauth-signature-timestamped"] ?? "";
		const body = JSON.stringify({ event: "ping", subscriptionId: sub.id, timestamp });
		expect(await verifyWebhookSignature("s", body, signature, { timestamp })).toBe(true);
		vi.setSystemTime(new Date("2026-01-01T01:00:00Z"));
		expect(await verifyWebhookSignature("s", body, signature, { timestamp })).toBe(false);
		vi.useRealTimers();
		vi.unstubAllGlobals();
	});
});
