/** Session cookies from the built-in handlers follow `baseUrl`, or the request when it is unset. */

import { eq } from "drizzle-orm";
import { describe, expect, it, vi } from "vitest";
import type { TrustedProxyConfig } from "../src/auth/client-ip.js";
import { oauth } from "../src/auth/oauth/plugin.js";
import type { OAuthProvider } from "../src/auth/oauth/types.js";
import { passkey } from "../src/auth/passkey-plugin.js";
import { SignInGateError } from "../src/auth/sign-in-gate.js";
import { users } from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";

vi.mock("../src/auth/passkey.js", async (importOriginal) => ({
	...(await importOriginal<typeof import("../src/auth/passkey.js")>()),
	createPasskeyModule: () => ({
		verifyAuthentication: async () => ({ userId: "member", userVerified: true, credential: {} }),
	}),
}));

const SECRET = "test-session-secret-that-is-at-least-32-chars!!";
const EMAIL = "member@example.com";
const PASSWORD = "correct horse battery";
const PROXY: TrustedProxyConfig = { trustedProxyCount: 1 };

const provider: OAuthProvider = {
	id: "mock",
	name: "Mock",
	authorizationUrl: "https://mock.example/auth",
	tokenUrl: "https://mock.example/token",
	userInfoUrl: "https://mock.example/userinfo",
	scopes: ["email"],
	async getAuthorizationUrl(state) {
		return `https://mock.example/auth?state=${state}`;
	},
	async exchangeCode() {
		return { accessToken: "at", tokenType: "Bearer", raw: {} };
	},
	async getUserInfo() {
		return { id: "provider-1", email: EMAIL, emailVerified: true, name: "Member", raw: {} };
	},
};

interface Deployment {
	baseUrl?: string;
	trustedProxy?: TrustedProxyConfig;
	origin: string;
	forwardedProto?: string;
}

async function setup(d: Deployment) {
	const theauth = await createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		...(d.baseUrl !== undefined && { baseUrl: d.baseUrl }),
		...(d.trustedProxy && { trustedProxy: d.trustedProxy }),
		auth: { session: { secret: SECRET } },
		username: {},
		plugins: [
			passkey({ rpId: "example.com", rpName: "t", origin: d.origin }),
			oauth({ providers: { mock: provider } }),
		],
	});
	await theauth.db.insert(users).values({
		id: "member",
		email: EMAIL,
		emailVerified: 1,
		createdAt: new Date(),
		updatedAt: new Date(),
	});
	const send = async (path: string, body?: unknown, token?: string, cookie?: string) => {
		const res = await theauth.plugins.handleRequest(
			new Request(`${d.origin}${path}`, {
				method: body === undefined ? "GET" : "POST",
				headers: {
					"content-type": "application/json",
					...(d.forwardedProto && { "x-forwarded-proto": d.forwardedProto }),
					...(token && { authorization: `Bearer ${token}` }),
					...(cookie && { cookie }),
				},
				...(body !== undefined && { body: JSON.stringify(body) }),
			}),
		);
		if (!res) throw new Error(`no route for ${path}`);
		return res;
	};
	return { theauth, send };
}

/** Every `Set-Cookie` each handler writes for a new session (or the state that leads to one). */
async function cookies(d: Deployment): Promise<Record<string, string[]>> {
	const { theauth, send } = await setup(d);

	const gated = await theauth.username?.signUp({ username: "bob", password: PASSWORD });
	await theauth.db
		.update(users)
		.set({ forcePasswordReset: 1 })
		.where(eq(users.id, gated?.user.id ?? ""));
	const err = await theauth.username
		?.signIn({ username: "bob", password: PASSWORD })
		.catch((e: unknown) => e);
	if (!(err instanceof SignInGateError) || err.decision.action === "allow") {
		throw new Error("expected a challenge");
	}
	const forced = await send("/auth/sign-in/password-change", {
		challenge: err.decision.challenge,
		newPassword: "yet another password",
	});

	const viaPasskey = await send("/auth/passkey/authenticate/verify", { response: {} });

	const start = await send("/auth/oauth/authorize/mock");
	const state = new URL(start.headers.get("location") ?? "").searchParams.get("state");
	const jar = start.headers
		.getSetCookie()
		.map((c) => c.split(";")[0])
		.join("; ");
	const callback = await send(
		`/auth/oauth/callback/mock?code=c&state=${state}`,
		undefined,
		undefined,
		jar,
	);

	const carol = await theauth.username?.signUp({ username: "carol", password: PASSWORD });
	const usernameChange = await theauth.username?.handleRequest(
		new Request(`${d.origin}/auth/username/change-password`, {
			method: "POST",
			headers: {
				"content-type": "application/json",
				cookie: `theauth_session=${carol?.session.token}`,
				...(d.forwardedProto && { "x-forwarded-proto": d.forwardedProto }),
			},
			body: JSON.stringify({
				userId: carol?.user.id,
				current: PASSWORD,
				newPassword: "a brand new password",
			}),
		}),
	);

	const read = (res: Response | null | undefined, name: string) =>
		(res?.headers.getSetCookie() ?? []).filter((c) => c.startsWith(`${name}=`));
	return {
		forcedChange: read(forced, "theauth_session"),
		passkey: read(viaPasskey, "theauth_session"),
		oauthCallback: read(callback, "theauth_session"),
		usernameChange: read(usernameChange, "theauth_session"),
	};
}

const CASES: Array<[string, Deployment, boolean]> = [
	["unset baseUrl, https request", { origin: "https://app.example.com" }, true],
	["unset baseUrl, http on a public host", { origin: "http://app.example.com" }, true],
	["unset baseUrl, http on localhost", { origin: "http://localhost:3000" }, false],
	[
		"unset baseUrl, trusted proxy reporting https",
		{ origin: "http://localhost:3000", trustedProxy: PROXY, forwardedProto: "https" },
		true,
	],
	[
		"unset baseUrl, untrusted forwarded header",
		{ origin: "http://localhost:3000", forwardedProto: "https" },
		false,
	],
	[
		"explicit http baseUrl",
		{ baseUrl: "http://app.example.com", origin: "https://app.example.com" },
		false,
	],
	[
		"explicit https baseUrl",
		{ baseUrl: "https://app.example.com", origin: "http://localhost:3000" },
		true,
	],
];

describe("session cookie Secure attribute", () => {
	it.each(CASES)("%s", async (_name, deployment, secure) => {
		const all = await cookies(deployment);
		for (const [handler, set] of Object.entries(all)) {
			expect(set, handler).toHaveLength(1);
			expect(set[0]?.split("; ").includes("Secure"), handler).toBe(secure);
		}
	});
});
