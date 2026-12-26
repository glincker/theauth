/** Linking a provider account takes a round trip to the provider: the request body names no identity. */
import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { claimVerifiedMailbox } from "../src/auth/email-claim.js";
import { createOAuthModule } from "../src/auth/oauth/module.js";
import { oauth } from "../src/auth/oauth/plugin.js";
import { oauthAccounts } from "../src/auth/oauth/schema.js";
import type { OAuthProvider, OAuthUserInfo } from "../src/auth/oauth/types.js";
import { users } from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";

const BASE = "https://app.example.com";

// The identity follows the authorization code, as with a real provider.
const IDENTITIES: Record<string, OAuthUserInfo> = {
	alice: { id: "p-alice", email: "alice@example.com", emailVerified: true, raw: {} },
	bob: { id: "p-bob", email: "bob@example.com", emailVerified: true, raw: {} },
	bobwork: { id: "p-bob-work", email: "bob@work.example", emailVerified: true, raw: {} },
	nomail: { id: "p-nomail", raw: {} },
};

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
	async exchangeCode(code) {
		return {
			accessToken: `at-${code}`,
			refreshToken: `rt-${code}`,
			expiresIn: 3600,
			tokenType: "Bearer",
			raw: {},
		};
	},
	async getUserInfo(accessToken) {
		return IDENTITIES[accessToken.slice(3)] as OAuthUserInfo;
	},
};

const setup = () =>
	createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		baseUrl: BASE,
		auth: { session: { secret: "test-session-secret-that-is-at-least-32-chars!!" } },
		plugins: [oauth({ providers: { mock } })],
	});
type T = Awaited<ReturnType<typeof setup>>;

async function send(theauth: T, path: string, init?: RequestInit): Promise<Response> {
	const res = await theauth.plugins.handleRequest(new Request(`${BASE}${path}`, init));
	if (!res) throw new Error("no response");
	return res;
}

const stateOf = (url: string) => new URL(url).searchParams.get("state") ?? "";
const callback = (theauth: T, code: string, state: string, cookie = "") =>
	send(theauth, `/auth/oauth/callback/mock?code=${code}&state=${state}`, {
		headers: { Cookie: cookie },
	});
const cookiesOf = (res: Response) =>
	res.headers
		.getSetCookie()
		.map((c) => c.split(";")[0])
		.join("; ");

async function signIn(theauth: T, code: string) {
	const start = await send(theauth, "/auth/oauth/authorize/mock");
	const state = stateOf(start.headers.get("location") ?? "");
	const res = await callback(theauth, code, state, cookiesOf(start));
	const info = new URL(res.headers.get("location") ?? "").searchParams.get("auth_user");
	return { cookie: cookiesOf(res), userId: (JSON.parse(info ?? "{}") as { id: string }).id };
}

async function startLink(theauth: T, session: string, extra: Record<string, unknown> = {}) {
	const res = await send(theauth, "/auth/oauth/link", {
		method: "POST",
		headers: { Cookie: session, "Content-Type": "application/json" },
		body: JSON.stringify({ provider: "mock", ...extra }),
	});
	const body = (await res.json()) as { url?: string };
	return { status: res.status, state: body.url ? stateOf(body.url) : "", cookie: cookiesOf(res) };
}

const ownerOf = async (theauth: T, providerAccountId: string) =>
	(
		await theauth.db
			.select()
			.from(oauthAccounts)
			.where(eq(oauthAccounts.providerAccountId, providerAccountId))
	)[0]?.userId;

describe("POST /auth/oauth/link", () => {
	it("links nothing from an identity sent in the request body", async () => {
		const theauth = await setup();
		const bob = await signIn(theauth, "bob");
		await startLink(theauth, bob.cookie, {
			userInfo: { id: "p-alice", raw: {} },
			tokens: { accessToken: "x", tokenType: "Bearer", raw: {} },
		});
		expect(await ownerOf(theauth, "p-alice")).toBeUndefined();
		expect((await signIn(theauth, "alice")).userId).not.toBe(bob.userId);
	});

	it("links the identity the provider returns to the signed-in user", async () => {
		const theauth = await setup();
		const bob = await signIn(theauth, "bob");
		const link = await startLink(theauth, bob.cookie);
		const res = await callback(theauth, "bobwork", link.state, link.cookie);
		expect(res.status).toBe(302);
		expect(res.headers.get("location")).toBe(`${BASE}/?linked=mock`);
		expect(res.headers.get("set-cookie")).not.toContain("theauth_session=");
		expect(await ownerOf(theauth, "p-bob-work")).toBe(bob.userId);
	});

	it("adopts an unassigned account only through its own callback", async () => {
		const theauth = await setup();
		const start = await send(theauth, "/auth/oauth/authorize/mock");
		const state = stateOf(start.headers.get("location") ?? "");
		await callback(theauth, "nomail", state, cookiesOf(start));
		const bob = await signIn(theauth, "bob");
		const link = await startLink(theauth, bob.cookie);
		expect((await callback(theauth, "nomail", link.state, link.cookie)).status).toBe(302);
		expect(await ownerOf(theauth, "p-nomail")).toBe(bob.userId);
	});

	it("refuses the callback in a browser that did not start the link", async () => {
		const theauth = await setup();
		const bob = await signIn(theauth, "bob");
		const link = await startLink(theauth, bob.cookie);
		const res = await callback(theauth, "alice", link.state);
		expect(res.status).toBe(403);
		expect(res.headers.get("set-cookie")).toBeNull();
		expect(await ownerOf(theauth, "p-alice")).toBeUndefined();
	});

	it("refuses a callback signed in as somebody else", async () => {
		const theauth = await setup();
		const alice = await signIn(theauth, "alice");
		const bob = await signIn(theauth, "bob");
		const link = await startLink(theauth, bob.cookie);
		const cookies = `${link.cookie}; ${alice.cookie}`;
		expect((await callback(theauth, "bobwork", link.state, cookies)).status).toBe(403);
		expect(await ownerOf(theauth, "p-bob-work")).toBeUndefined();
	});

	it("does not move an identity that belongs to another user", async () => {
		const theauth = await setup();
		const alice = await signIn(theauth, "alice");
		const bob = await signIn(theauth, "bob");
		const link = await startLink(theauth, bob.cookie);
		expect((await callback(theauth, "alice", link.state, link.cookie)).status).toBe(400);
		expect(await ownerOf(theauth, "p-alice")).toBe(alice.userId);
	});

	it("drops a link in flight when the mailbox is claimed", async () => {
		const theauth = await setup();
		const bob = await signIn(theauth, "bob");
		const link = await startLink(theauth, bob.cookie);
		await theauth.db.update(users).set({ emailVerified: 0 }).where(eq(users.id, bob.userId));
		await claimVerifiedMailbox(theauth.db, bob.userId);
		const res = await callback(theauth, "bobwork", link.state, link.cookie);
		expect(res.status).toBe(403);
		expect(await ownerOf(theauth, "p-bob-work")).toBeUndefined();
	});
});

describe("linkAccount on an unassigned account", () => {
	it("does not keep a stored refresh token the caller did not supply", async () => {
		const theauth = await setup();
		const start = await send(theauth, "/auth/oauth/authorize/mock");
		const state = stateOf(start.headers.get("location") ?? "");
		await callback(theauth, "nomail", state, cookiesOf(start));
		const mod = createOAuthModule(theauth.db, { providers: { mock } });
		const account = await mod.linkAccount(
			"someone",
			"mock",
			{ id: "p-nomail", raw: {} },
			{ accessToken: "new", tokenType: "Bearer", raw: {} },
		);
		expect(account.refreshToken).toBeNull();
	});
});
