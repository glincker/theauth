/** One conformance world: instances of createTheAuth sharing an in-memory database and a fake clock. */

import { emailOtp } from "../../src/auth/email-otp-plugin.js";
import { emailCredentialKey } from "../../src/auth/email-password.js";
import { magicLink } from "../../src/auth/magic-link-plugin.js";
import { oauth } from "../../src/auth/oauth/plugin.js";
import type { OAuthProvider } from "../../src/auth/oauth/types.js";
import { passkey } from "../../src/auth/passkey-plugin.js";
import { scim } from "../../src/auth/scim-plugin.js";
import { twoFactor } from "../../src/auth/totp-plugin.js";
import { pbkdf2Hash } from "../../src/crypto/web-crypto.js";
import type { Database, ProviderDatabaseConfig } from "../../src/db/database.js";
import { createDatabase } from "../../src/db/database.js";
import { usernameAccounts, users } from "../../src/db/schema.js";
import { createTheAuthHandler } from "../../src/http/router.js";
import type { PersistentSessionsConfig } from "../../src/session/persistent/index.js";
import type { TheAuth } from "../../src/theauth-core.js";
import { createTheAuthWith } from "../../src/theauth-core.js";
import type { TheAuthConfig } from "../../src/types.js";
import { RP_ID } from "./authenticator.js";

export const ORIGIN = `https://${RP_ID}`;
export const BASE = `${ORIGIN}/api/theauth`;
export const SESSION_COOKIE = "theauth_session";
export const REMEMBER_COOKIE = "theauth_remember";
export const INTENT_COOKIE = "theauth_remember_intent";
export const SCIM_TOKEN = "scim-bearer-token-for-conformance";
const SECRET = "conformance-session-secret-32-bytes!!";
const PERSIST_SECRET = "conformance-persist-secret-32-bytes!!";
const ITERATIONS = 1000;

export interface ScenarioConfig {
	sessionTtl?: number;
	idleTimeout?: number;
	absoluteLifetime?: number;
	grace?: number;
	maxSessions?: number;
	rejectAtCap?: boolean;
	totp?: boolean;
	accountState?: boolean;
}

export interface Instance {
	auth: TheAuth;
	handle: (request: Request) => Promise<Response>;
}

export interface World {
	db: Database;
	dialect: "sqlite" | "postgres" | "mysql";
	clock: { ms: number };
	/** What the harness hooks answer, changed by steps. */
	policy: { decision: string; limits: Map<string, { idle: number; absolute: number }> };
	mail: Map<string, string>;
	oauthEmail: { current: string };
	instances: Map<string, Instance>;
	start(name: string): Promise<Instance>;
	instance(name?: string): Instance;
}

/** A real server instead of the shared in-memory SQLite. Every instance opens its own connection. */
export interface Backend {
	database: ProviderDatabaseConfig;
	open(): Promise<Database>;
}

export interface WorldOptions {
	backend?: Backend;
	scenario?: ScenarioConfig;
	persistent?: Partial<PersistentSessionsConfig> | false;
	config?: Partial<TheAuthConfig>;
}

export async function createWorld(options: WorldOptions = {}): Promise<World> {
	const scenario = options.scenario ?? {};
	const memory = options.backend
		? null
		: await createDatabase({ provider: "sqlite", url: ":memory:" });
	const backend: Backend = options.backend ?? {
		database: { provider: "sqlite", url: ":memory:" },
		open: async () => memory as Database,
	};
	const clock = { ms: Math.floor(Date.now() / 1000) * 1000 };
	const policy: World["policy"] = { decision: "allow", limits: new Map() };
	const mail = new Map<string, string>();
	const oauthEmail = { current: "" };

	const provider: OAuthProvider = {
		id: "mock",
		name: "Mock",
		authorizationUrl: "https://mock.example/auth",
		tokenUrl: "https://mock.example/token",
		userInfoUrl: "https://mock.example/userinfo",
		scopes: ["email"],
		getAuthorizationUrl: async (state) => `https://mock.example/auth?state=${state}`,
		exchangeCode: async () => ({ accessToken: "at", tokenType: "Bearer", raw: {} }),
		getUserInfo: async () => ({
			id: `provider:${oauthEmail.current}`,
			email: oauthEmail.current,
			emailVerified: true,
			name: "Member",
			raw: {},
		}),
	};

	const persistent: PersistentSessionsConfig = {
		secret: PERSIST_SECRET,
		idleTimeoutMs: (scenario.idleTimeout ?? 30 * 86_400) * 1000,
		absoluteLifetimeMs: (scenario.absoluteLifetime ?? 90 * 86_400) * 1000,
		graceMs: (scenario.grace ?? 30) * 1000,
		refreshRateLimitPerMinute: 100_000,
		limits: ({ userId }) => {
			const limit = policy.limits.get(userId);
			return limit
				? { idleTimeoutMs: limit.idle * 1000, absoluteLifetimeMs: limit.absolute * 1000 }
				: {};
		},
		check: () => {
			if (policy.decision === "error") throw new Error("policy backend down");
			return policy.decision as "allow" | "deny" | "revoke";
		},
		...(options.persistent || {}),
	};

	const config = (): TheAuthConfig => ({
		database: backend.database,
		baseUrl: ORIGIN,
		trustedProxy: { trustedHeader: "x-real-ip" },
		agents: { enabled: true },
		auth: {
			session: {
				secret: SECRET,
				maxAge: scenario.sessionTtl ?? 3600,
				now: () => clock.ms,
				...(scenario.maxSessions && { maxConcurrent: scenario.maxSessions }),
				...(scenario.rejectAtCap && { onLimit: "reject" as const }),
				...(options.persistent !== false && { persistent }),
			},
		},
		admin: {},
		apiKeys: {},
		org: {},
		emailPassword: { requireVerification: false, pbkdf2Iterations: ITERATIONS, lockout: false },
		passwordReset: {
			resetUrl: `${ORIGIN}/reset`,
			pbkdf2Iterations: ITERATIONS,
			sendResetEmail: async (email, token) => {
				mail.set(`reset:${email}`, token);
			},
		},
		signInGate: { require2faFor: ["password"] },
		// Scripted steps sign in several times within one time step.
		totp: { allowCodeReuse: true },
		plugins: [
			twoFactor({ allowCodeReuse: true }),
			passkey({ rpName: "Conformance", rpId: RP_ID, origin: ORIGIN, attestation: "none" }),
			oauth({ providers: { mock: provider } }),
			scim({ bearerToken: SCIM_TOKEN }),
			magicLink({
				appUrl: ORIGIN,
				sendMagicLink: async (email, token) => {
					mail.set(`magic:${email}`, token);
				},
			}),
			emailOtp({
				resendCooldownSeconds: 0,
				sendOtp: async (email, code) => {
					mail.set(`otp:${email}`, code);
				},
			}),
		],
		...options.config,
	});

	const instances = new Map<string, Instance>();
	const world: World = {
		db: undefined as unknown as Database,
		dialect: backend.database.provider as World["dialect"],
		clock,
		policy,
		mail,
		oauthEmail,
		instances,
		async start(name) {
			const db = await backend.open();
			const auth = await createTheAuthWith(config(), async () => db);
			world.db ??= db;
			const handle = createTheAuthHandler(auth, {
				rateLimit: false,
				routes: { management: false, explain: false, devices: false, mcp: false },
			});
			const instance = { auth, handle };
			instances.set(name, instance);
			return instance;
		},
		instance(name = "default") {
			const found = instances.get(name);
			if (!found) throw new Error(`unknown instance ${name}`);
			return found;
		},
	};
	await world.start("default");
	return world;
}

export interface Reply {
	status: number;
	code: string;
	body: Record<string, unknown>;
	headers: Headers;
	/** Cookie values this response sets (deletions excluded). */
	cookies: Record<string, string>;
	/** Cookies this response deletes. */
	cleared: string[];
	/** `name=value; Expires=...`, the identity of a cookie. Max-Age is left out. */
	raw: Record<string, string>;
}

let clientNumber = 0;

export interface CallOptions {
	body?: unknown;
	cookies?: Record<string, string | undefined>;
	headers?: Record<string, string>;
	instance?: Instance;
}

export async function call(
	world: World,
	method: string,
	path: string,
	options: CallOptions = {},
): Promise<Reply> {
	clientNumber += 1;
	const cookie = Object.entries(options.cookies ?? {})
		.filter(([, value]) => value)
		.map(([name, value]) => `${name}=${value}`)
		.join("; ");
	const request = new Request(`${BASE}${path}`, {
		method,
		headers: {
			// A new address per call keeps the per route limits out of the way.
			"x-real-ip": `10.${(clientNumber >> 16) & 255}.${(clientNumber >> 8) & 255}.${clientNumber & 255}`,
			"user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Firefox/130.0",
			...(method !== "GET" && { origin: ORIGIN }),
			...(options.body !== undefined && { "content-type": "application/json" }),
			...(cookie && { cookie }),
			...options.headers,
		},
		...(options.body !== undefined && { body: JSON.stringify(options.body) }),
	});
	const response = await (options.instance ?? world.instance()).handle(request);
	const text = await response.text();
	let body: Record<string, unknown> = {};
	try {
		body = JSON.parse(text) as Record<string, unknown>;
	} catch {
		// Redirects and 204 carry no JSON.
	}
	const reply: Reply = {
		status: response.status,
		code: (body.error as { code?: string } | undefined)?.code ?? "",
		body,
		headers: response.headers,
		cookies: {},
		cleared: [],
		raw: {},
	};
	for (const header of response.headers.getSetCookie()) {
		const [pair = "", ...attributes] = header.split("; ");
		const name = pair.slice(0, pair.indexOf("="));
		const value = pair.slice(pair.indexOf("=") + 1);
		if (!value) {
			reply.cleared.push(name);
			continue;
		}
		reply.cookies[name] = value;
		reply.raw[name] = `${pair}; ${attributes.find((a) => a.startsWith("Expires=")) ?? ""}`;
	}
	return reply;
}

export interface TestUser {
	id: string;
	email: string;
	password: string;
}

export async function createUser(world: World, name: string): Promise<TestUser> {
	const user = {
		id: `user-${name}`,
		email: `${name}@ps.example.com`,
		password: `pw-${crypto.randomUUID()}`,
	};
	const now = new Date();
	await world.db.insert(users).values({
		id: user.id,
		email: user.email,
		emailVerified: 1,
		createdAt: now,
		updatedAt: now,
	});
	await world.db.insert(usernameAccounts).values({
		id: `account-${name}`,
		userId: user.id,
		username: emailCredentialKey(user.email),
		passwordHash: await pbkdf2Hash(user.password, undefined, ITERATIONS),
		createdAt: now,
		updatedAt: now,
	});
	return user;
}

export async function passwordSignIn(
	world: World,
	user: TestUser,
	body: Record<string, unknown> = { remember: true },
	cookies: Record<string, string | undefined> = {},
): Promise<Reply> {
	return call(world, "POST", "/auth/email/sign-in", {
		body: { email: user.email, password: user.password, ...body },
		cookies,
	});
}
