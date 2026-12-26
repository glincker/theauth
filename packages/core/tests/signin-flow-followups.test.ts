import { eq } from "drizzle-orm";
import { describe, expect, it, vi } from "vitest";
import { createAdminModule } from "../src/auth/admin.js";
import { emailOtp } from "../src/auth/email-otp-plugin.js";
import type { OAuthProvider } from "../src/auth/oauth/types.js";
import { createOAuthProxyModule } from "../src/auth/oauth-proxy.js";
import { createPasswordResetModule } from "../src/auth/password-reset.js";
import { createPolarModule } from "../src/auth/polar.js";
import { polar } from "../src/auth/polar-plugin.js";
import { createScimModule } from "../src/auth/scim.js";
import { createSignInGate } from "../src/auth/sign-in-gate.js";
import { createTotpModule } from "../src/auth/totp.js";
import type { Database } from "../src/db/database.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { totpRecords, usernameAccounts, users } from "../src/db/schema.js";
import type { PluginContext, PluginEndpoint } from "../src/plugin/types.js";
import { memoryStorage } from "../src/storage/memory.js";
import { totpCode } from "./totp-code.js";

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

async function userRow(db: Database, id: string) {
	const [row] = await db.select().from(users).where(eq(users.id, id));
	return row;
}

async function endpoints(
	plugin: { init?: (ctx: PluginContext) => Promise<unknown> },
	ctx: Partial<PluginContext>,
): Promise<Map<string, PluginEndpoint>> {
	const found = new Map<string, PluginEndpoint>();
	await plugin.init?.({
		...ctx,
		addEndpoint: (e: PluginEndpoint) => found.set(e.path, e),
	} as PluginContext);
	return found;
}

const post = (path: string, body: unknown): Request =>
	new Request(`https://a.example.com${path}`, { method: "POST", body: JSON.stringify(body) });

describe("SCIM edits during a ban", () => {
	const patch = (path: string, value: unknown): Request =>
		new Request("https://a.example.com/scim/v2/Users/u1", {
			method: "PATCH",
			headers: { Authorization: "Bearer t", "Content-Type": "application/scim+json" },
			body: JSON.stringify({
				schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
				Operations: [{ op: "replace", path, value }],
			}),
		});

	it("leaves scim:active alone when the patch does not change active", async () => {
		const db = await freshDb();
		await addUser(db);
		await db.update(users).set({ banned: 1 }).where(eq(users.id, "u1"));
		const scim = createScimModule({ bearerToken: "t" }, db);
		expect((await scim.handleRequest(patch("displayName", "New")))?.status).toBe(200);
		const row = await userRow(db, "u1");
		expect(row?.banned).toBe(1);
		expect(row?.metadata?.["scim:active"]).toBeUndefined();
	});

	it("records a deactivation, and unban clears it", async () => {
		const db = await freshDb();
		await addUser(db);
		await db.update(users).set({ banned: 1 }).where(eq(users.id, "u1"));
		const scim = createScimModule({ bearerToken: "t" }, db);
		await scim.handleRequest(patch("active", false));
		expect((await userRow(db, "u1"))?.metadata?.["scim:active"]).toBe(false);
		await createAdminModule({}, db).unbanUser("u1");
		expect((await userRow(db, "u1"))?.metadata?.["scim:active"]).toBeUndefined();
	});
});

describe("SCIM active sent as text", () => {
	it('deactivates on active "False"', async () => {
		const db = await freshDb();
		await addUser(db);
		const scim = createScimModule({ bearerToken: "t" }, db);
		const res = await scim.handleRequest(
			new Request("https://a.example.com/scim/v2/Users/u1", {
				method: "PATCH",
				headers: { Authorization: "Bearer t", "Content-Type": "application/scim+json" },
				body: JSON.stringify({
					schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
					Operations: [{ op: "replace", path: "active", value: "False" }],
				}),
			}),
		);
		expect(res?.status).toBe(200);
		expect((await userRow(db, "u1"))?.metadata?.["scim:active"]).toBe(false);
	});
});

describe("TOTP code use", () => {
	it("does not accept the enable code again", async () => {
		const db = await freshDb();
		await addUser(db);
		const totp = createTotpModule({}, db);
		const { secret } = await totp.setup("u1");
		const code = await totpCode(secret);
		expect((await totp.enable("u1", code)).enabled).toBe(true);
		expect((await totp.verify("u1", code)).valid).toBe(false);
	});

	it("shares used codes between the gate and a module with its own storage", async () => {
		const db = await freshDb();
		await addUser(db);
		const attemptStorage = memoryStorage();
		const totp = createTotpModule({ attemptStorage }, db);
		const { secret } = await totp.setup("u1");
		await totp.enable("u1", await totpCode(secret, -30));
		const gate = createSignInGate({
			db,
			totpConfig: { attemptStorage },
			config: { require2faFor: ["password"] },
		});
		const first = await gate.evaluate({ userId: "u1", method: "password" });
		if (first.action !== "two_factor_required") throw new Error("expected 2fa");
		const code = await totpCode(secret);
		expect((await totp.verify("u1", code)).valid).toBe(true);
		const done = await gate.completeTwoFactor({ challenge: first.challenge, code });
		expect(done.ok).toBe(false);
	});

	it("spends a backup code once across module instances", async () => {
		const db = await freshDb();
		await addUser(db);
		const a = createTotpModule({ attemptStorage: memoryStorage() }, db);
		const b = createTotpModule({ attemptStorage: memoryStorage() }, db);
		const { secret, backupCodes } = await a.setup("u1");
		await a.enable("u1", await totpCode(secret));
		const [one, two] = backupCodes as [string, string];
		const same = await Promise.all([a.verify("u1", one), b.verify("u1", one)]);
		expect(same.filter((r) => r.valid)).toHaveLength(1);
		const both = await Promise.all([a.verify("u1", two), b.verify("u1", backupCodes[2] ?? "")]);
		expect(both.every((r) => r.valid)).toBe(true);
		const [row] = await db.select().from(totpRecords);
		expect((row?.backupCodes as { used: boolean }[]).filter((c) => c.used)).toHaveLength(3);
	});
});

describe("shared email OTP budget", () => {
	it("counts in the rateLimit storage by default", async () => {
		const db = await freshDb();
		const store = memoryStorage();
		const incr = vi.spyOn(store, "incr");
		let sent = "";
		const eps = await endpoints(
			emailOtp({
				sendOtp: async (_email, code) => {
					sent = code;
				},
			}),
			{
				db,
				config: {} as PluginContext["config"],
				sessionManager: {} as PluginContext["sessionManager"],
				secondaryStorage: { for: () => store },
			},
		);
		await eps
			.get("/auth/email-otp/send")
			?.handler(post("/auth/email-otp/send", { email: "a@example.com" }), {} as never);
		const code = sent === "000000" ? "111111" : "000000";
		await eps
			.get("/auth/email-otp/verify")
			?.handler(post("/auth/email-otp/verify", { email: "a@example.com", code }), {} as never);
		expect(incr).toHaveBeenCalledWith("email-otp:a@example.com", 900);
	});
});

describe("Polar", () => {
	it("refuses a product outside the allow list", async () => {
		const db = await freshDb();
		const eps = await endpoints(polar({ accessToken: "a", webhookSecret: "w" }), {
			db,
			config: {} as PluginContext["config"],
		});
		const res = await eps
			.get("/auth/polar/checkout")
			?.handler(post("/auth/polar/checkout", { productId: "p1" }), {
				getUser: async () => ({ id: "u1" }),
			} as never);
		expect(res?.status).toBe(403);
	});

	it("answers 409 while a delivery is processing and 200 duplicate after success", async () => {
		const db = await freshDb();
		await addUser(db);
		let release = (): void => undefined;
		const blocked = new Promise<void>((resolve) => {
			release = resolve;
		});
		const module = createPolarModule(
			{ accessToken: "a", webhookSecret: "w", onSubscriptionChange: () => blocked },
			db,
		);
		const body = JSON.stringify({
			type: "subscription.updated",
			data: {
				id: "s1",
				status: "active",
				product_id: "p1",
				customer_id: "c1",
				current_period_end: new Date().toISOString(),
				cancel_at_period_end: false,
				metadata: { theauth_user_id: "u1" },
			},
		});
		const key = await crypto.subtle.importKey(
			"raw",
			new TextEncoder().encode("w"),
			{ name: "HMAC", hash: "SHA-256" },
			false,
			["sign"],
		);
		const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
		const hex = Array.from(new Uint8Array(mac), (b) => b.toString(16).padStart(2, "0")).join("");
		const deliver = () =>
			module.handleWebhook(
				new Request("https://a.example.com/auth/polar/webhook", {
					method: "POST",
					body,
					headers: { "webhook-signature": `sha256=${hex}` },
				}),
			);
		const first = deliver();
		await new Promise((resolve) => setTimeout(resolve, 20));
		expect((await deliver()).status).toBe(409);
		release();
		expect((await first).status).toBe(200);
		expect(await (await deliver()).json()).toMatchObject({ duplicate: true });
	});
});

describe("password reset delivery", () => {
	it("answers before the mail is sent and hands the send to waitUntil", async () => {
		const db = await freshDb();
		await addUser(db);
		const now = new Date();
		await db.insert(usernameAccounts).values({
			id: "a1",
			userId: "u1",
			username: "u1",
			passwordHash: "x",
			createdAt: now,
			updatedAt: now,
		});
		const waitUntil = vi.fn();
		const reset = createPasswordResetModule(
			{
				sendResetEmail: () => new Promise<void>(() => {}),
				resetUrl: "https://a.example.com/reset",
				waitUntil,
			},
			db,
			{} as never,
			{
				revokeTokens: async () => {},
				createToken: async () => ({ success: true, data: { token: "t" } }),
			} as never,
		);
		expect(await reset.requestReset("u1@example.com")).toMatchObject({ success: true });
		expect(waitUntil).toHaveBeenCalledOnce();
	});
});

describe("OAuth proxy", () => {
	const provider = {
		id: "google",
		getAuthorizationUrl: async (state: string) => `https://p.example.com/auth?state=${state}`,
		exchangeCode: async () => ({ accessToken: "at", raw: {} }),
	} as unknown as OAuthProvider;
	const BASE = "https://a.example.com";

	it("limits /token separately from /start", async () => {
		const mod = createOAuthProxyModule(
			{ allowedRedirectUris: ["app://cb"], rateLimit: { max: 1, windowSeconds: 60 } },
			{ google: provider },
			BASE,
		);
		await mod.handleRequest(
			new Request(`${BASE}/auth/oauth-proxy/start?provider=google&redirect_uri=app://cb`),
		);
		const res = await mod.handleRequest(
			post("/auth/oauth-proxy/token", { code: "x", code_verifier: "y" }),
		);
		expect(res?.status).toBe(400);
	});

	it("warns for redirect delivery and lets an updated app ask for a code", async () => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const mod = createOAuthProxyModule(
			{ allowedRedirectUris: ["app://cb"], tokenDelivery: "redirect" },
			{ google: provider },
			BASE,
		);
		expect(warn).toHaveBeenCalledOnce();
		const old = await mod.startFlow("google", "app://cb", undefined, "a".repeat(43));
		expect((await mod.handleCallback("c", old.proxyState)).redirectUrl).toContain("access_token=");
		const res = await mod.handleRequest(
			new Request(
				`${BASE}/auth/oauth-proxy/start?provider=google&redirect_uri=app://cb&response_mode=code&code_challenge=${"a".repeat(43)}`,
			),
		);
		const { proxyState } = (await res?.json()) as { proxyState: string };
		const { redirectUrl } = await mod.handleCallback("c", proxyState);
		expect(redirectUrl).toContain("code=");
		expect(redirectUrl).not.toContain("access_token");
		warn.mockRestore();
	});
});
