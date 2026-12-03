/** A password change ends the user's sessions and gives the caller a replacement. */

import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { replaceSessionsAfterPasswordChange } from "../src/auth/password-change-sessions.js";
import { createSignInGate, SignInGateError } from "../src/auth/sign-in-gate.js";
import { createUsernameAuthModule } from "../src/auth/username.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { sessions as sessionRows, users } from "../src/db/schema.js";
import type { SessionManager } from "../src/session/session.js";
import { createSessionManager } from "../src/session/session.js";
import { createTheAuth } from "../src/theauth.js";

const SECRET = "test-session-secret-that-is-at-least-32-chars!!";
const OLD = "correct horse battery";
const NEW = "a brand new password";

const post = (token: string) =>
	new Request("https://app.example.com/x", {
		method: "POST",
		headers: { authorization: `Bearer ${token}` },
	});

const sessionCookie = (cookies: string[]) => cookies.find((c) => c.startsWith("theauth_session="));
const cookieToken = (cookies: string[]) =>
	decodeURIComponent(sessionCookie(cookies)?.split(";")[0]?.split("=")[1] ?? "");

const bearer = post;

async function limitSetup() {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const real = createSessionManager({ secret: SECRET }, db);
	let calls = 0;
	const failOn = new Set<number>();
	const sessions: SessionManager = {
		...real,
		async revokeAll(userId) {
			calls += 1;
			if (failOn.has(calls)) throw new Error("store unavailable");
			await real.revokeAll(userId);
		},
	};
	const gate = createSignInGate({ db, sessionSecret: SECRET });
	const mod = createUsernameAuthModule({}, db, sessions, gate);
	const userId = (await mod.signUp({ username: "alice", password: OLD })).user.id;
	const change = (request?: Request) =>
		mod.changePassword(userId, OLD, NEW, request && { request });
	const signIn = async (password: string) =>
		(await mod.signIn({ username: "alice", password })).session.token;
	await real.revokeAll(userId);
	const challenge = async () => {
		await db.update(users).set({ forcePasswordReset: 1 }).where(eq(users.id, userId));
		const decision = await gate.evaluate({ userId, method: "password" });
		if (decision.action !== "password_change_required") throw new Error("expected change");
		return decision.challenge;
	};
	const forced = (token: string) =>
		gate.completePasswordChange({ challenge: token, newPassword: NEW });
	const unflag = () => db.update(users).set({ forcePasswordReset: 0 }).where(eq(users.id, userId));
	return { db, sessions: real, userId, change, signIn, failOn, challenge, forced, unflag };
}

describe("username password change limits", () => {
	it("ends sessions and issues none to a direct caller", async () => {
		const w = await limitSetup();
		const mine = await w.signIn(OLD);
		const result = await w.change();
		expect(result.session).toBeNull();
		expect(await w.sessions.validate(mine)).toBeNull();
		expect(await w.sessions.list(w.userId)).toHaveLength(0);
	});

	it("issues none when the request carries a credential that is not a session", async () => {
		const w = await limitSetup();
		await w.signIn(OLD);
		const result = await w.change(bearer("sk_live_not_a_session"));
		expect(result.session).toBeNull();
		expect(await w.sessions.list(w.userId)).toHaveLength(0);
	});

	it("does not outlive the replaced session", async () => {
		const w = await limitSetup();
		const { token, session } = await w.sessions.create(w.userId);
		const end = new Date(Math.floor(Date.now() / 1000) * 1000 + 60_000);
		await w.db.update(sessionRows).set({ expiresAt: end }).where(eq(sessionRows.id, session.id));
		const result = await w.change(bearer(token));
		const next = await w.sessions.validate(result.session?.token ?? "");
		expect(next).not.toBeNull();
		expect(next?.expiresAt.getTime()).toBeLessThanOrEqual(end.getTime());
	});

	it.each(["reject", "evict-oldest"] as const)("does not trip a session cap (%s)", async (mode) => {
		const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
		await createTables(db, "sqlite");
		const sessions = createSessionManager({ secret: SECRET, maxConcurrent: 2, onLimit: mode }, db);
		const mod = createUsernameAuthModule({}, db, sessions);
		const first = await mod.signUp({ username: "alice", password: OLD });
		await mod.signIn({ username: "alice", password: OLD });
		const mine = first.session.token;
		const result = await mod.changePassword(first.user.id, OLD, NEW, { request: post(mine) });
		expect(await sessions.validate(mine)).toBeNull();
		expect(await sessions.validate(result.session?.token ?? "")).not.toBeNull();
	});

	it("changes nothing when sessions cannot be revoked first", async () => {
		const w = await limitSetup();
		const mine = await w.signIn(OLD);
		w.failOn.add(1);
		await expect(w.change(bearer(mine))).rejects.toThrow("store unavailable");
		expect(await w.signIn(OLD)).toBeTruthy();
	});

	it("leaves no old session alive when the second revocation fails", async () => {
		const w = await limitSetup();
		const mine = await w.signIn(OLD);
		w.failOn.add(2);
		await expect(w.change(bearer(mine))).rejects.toThrow("store unavailable");
		expect(await w.sessions.list(w.userId)).toHaveLength(0);
	});

	it("does not complete a forced change when sessions cannot be revoked", async () => {
		const w = await limitSetup();
		const mine = await w.signIn(OLD);
		const token = await w.challenge();
		w.failOn.add(1);
		await expect(w.forced(token)).rejects.toThrow("store unavailable");
		expect(await w.sessions.validate(mine)).not.toBeNull();
		await w.unflag();
		expect(await w.signIn(OLD)).toBeTruthy();
	});

	it("leaves no old session alive when a forced change fails late", async () => {
		const w = await limitSetup();
		const mine = await w.signIn(OLD);
		const token = await w.challenge();
		w.failOn.add(2);
		await expect(w.forced(token)).rejects.toThrow("store unavailable");
		expect(await w.sessions.validate(mine)).toBeNull();
	});
});

describe("direct completePasswordChange", () => {
	it("ends sessions without any HTTP layer", async () => {
		const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
		await createTables(db, "sqlite");
		const sessions = createSessionManager({ secret: SECRET }, db);
		const gate = createSignInGate({ db, sessionSecret: SECRET });
		const mod = createUsernameAuthModule({}, db, sessions, gate);
		const { user, session } = await mod.signUp({ username: "bob", password: OLD });
		await db.update(users).set({ forcePasswordReset: 1 }).where(eq(users.id, user.id));
		const decision = await gate.evaluate({ userId: user.id, method: "password" });
		if (decision.action !== "password_change_required") throw new Error("expected change");

		const done = await gate.completePasswordChange({
			challenge: decision.challenge,
			newPassword: NEW,
		});

		expect(done).toMatchObject({ ok: true, next: { action: "allow" } });
		expect(await sessions.validate(session.token)).toBeNull();
	});
});

describe("username change-password", () => {
	async function usernameSetup(revoke?: boolean) {
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			auth: { session: { secret: SECRET, maxConcurrent: 2, onLimit: "reject" } },
			username: revoke === undefined ? {} : { revokeSessionsOnPasswordChange: revoke },
		});
		const username = theauth.username;
		const sessions = theauth.auth.session;
		if (!username || !sessions) throw new Error("modules missing");
		const first = await username.signUp({ username: "alice", password: OLD });
		const second = await username.signIn({ username: "alice", password: OLD });
		const change = (
			headers: Record<string, string> = { cookie: `theauth_session=${second.session.token}` },
		) =>
			username.handleRequest(
				new Request("https://app.example.com/auth/username/change-password", {
					method: "POST",
					headers: { "content-type": "application/json", ...headers },
					body: JSON.stringify({ userId: first.user.id, current: OLD, newPassword: NEW }),
				}),
			);
		const tokens = [first.session.token, second.session.token];
		return { theauth, username, sessions, userId: first.user.id, tokens, change };
	}

	it("ends every session and sets a replacement cookie", async () => {
		const w = await usernameSetup();
		const res = await w.change();
		expect(res?.status).toBe(200);
		const body = (await res?.json()) as { success: boolean; session: object };
		expect(body.session).not.toHaveProperty("token");
		for (const token of w.tokens) expect(await w.sessions.validate(token)).toBeNull();
		const cookies = res?.headers.getSetCookie() ?? [];
		expect(sessionCookie(cookies)).toContain("Secure");
		expect(await w.sessions.validate(cookieToken(cookies))).not.toBeNull();
	});

	it("puts the replacement token in the body for a bearer caller", async () => {
		const w = await usernameSetup();
		const res = await w.change({ authorization: `Bearer ${w.tokens[1]}` });
		const body = (await res?.json()) as { session: { token: string } };
		expect(await w.sessions.validate(body.session.token)).not.toBeNull();
	});

	it("leaves sessions alone when revokeSessionsOnPasswordChange is false", async () => {
		const w = await usernameSetup(false);
		const res = await w.change();
		expect(await res?.json()).toEqual({ success: true });
		expect(res?.headers.getSetCookie()).toHaveLength(0);
		for (const token of w.tokens) expect(await w.sessions.validate(token)).not.toBeNull();
	});

	it("ends sessions on a forced change", async () => {
		const w = await usernameSetup();
		await w.theauth.db.update(users).set({ forcePasswordReset: 1 }).where(eq(users.id, w.userId));
		const err = await w.username
			.signIn({ username: "alice", password: OLD })
			.catch((e: unknown) => e);
		if (!(err instanceof SignInGateError) || err.decision.action !== "password_change_required") {
			throw new Error("expected a password change challenge");
		}
		const res = await w.theauth.plugins.handleRequest(
			new Request("http://localhost/auth/sign-in/password-change", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ challenge: err.decision.challenge, newPassword: NEW }),
			}),
		);
		expect(res?.status).toBe(200);
		for (const token of w.tokens) expect(await w.sessions.validate(token)).toBeNull();
	});
});

describe("replacement session", () => {
	async function setup() {
		const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
		await createTables(db, "sqlite");
		const sessions = createSessionManager({ secret: SECRET }, db);
		const addUser = (id: string) =>
			db.insert(users).values({
				id,
				email: `${id}@example.com`,
				createdAt: new Date(),
				updatedAt: new Date(),
			});
		await addUser("me");
		await addUser("other");
		const signIn = async () => (await sessions.create("me")).token;
		return { sessions, userId: "me", signIn };
	}

	it("is not issued for an impersonation session", async () => {
		const w = await setup();
		const { token } = await w.sessions.create(w.userId, { sessionType: "impersonation" });
		expect(await replaceSessionsAfterPasswordChange(w.sessions, w.userId, post(token))).toBeNull();
		expect(await w.sessions.list(w.userId)).toHaveLength(0);
	});

	it("is null, with sessions ended, when a new one cannot be created", async () => {
		const w = await setup();
		const mine = await w.signIn();
		const failing = {
			...w.sessions,
			create: async () => {
				throw new Error("unavailable");
			},
		};
		expect(await replaceSessionsAfterPasswordChange(failing, w.userId, post(mine))).toBeNull();
		expect(await w.sessions.validate(mine)).toBeNull();
	});

	it("is not issued for another user's token, which stays valid", async () => {
		const w = await setup();
		const { token } = await w.sessions.create("other");
		const mine = await w.signIn();
		expect(await replaceSessionsAfterPasswordChange(w.sessions, w.userId, post(token))).toBeNull();
		expect(await w.sessions.validate(mine)).toBeNull();
		expect(await w.sessions.validate(token)).not.toBeNull();
	});
});
