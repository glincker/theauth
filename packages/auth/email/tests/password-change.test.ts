/** A password change ends sessions. Only a presented one is replaced, and never for longer. */

import { describe, expect, it } from "vitest";
import { eq } from "../../../core/node_modules/drizzle-orm/index.js";
import { createSignInGate } from "../../../core/src/auth/sign-in-gate.js";
import { createDatabase } from "../../../core/src/db/database.js";
import { createTables } from "../../../core/src/db/migrations.js";
import { sessions as sessionRows, users } from "../../../core/src/db/schema.js";
import type { SessionManager } from "../../../core/src/session/session.js";
import { createSessionManager } from "../../../core/src/session/session.js";
import { createTheAuth } from "../../../core/src/theauth.js";
import { createEmailAuth } from "../src/email-auth.js";
import { emailPassword } from "../src/plugin.js";
import type { EmailAuthConfig } from "../src/types.js";

const SECRET = "test-session-secret-that-is-at-least-32-chars!!";
const OLD = "Password123";
const NEW = "NewPassword456";
const EMAIL = "a@example.com";
const URL_BASE = "https://app.example.com/auth/change-password";

const mail = {
	sendVerificationEmail: async () => {},
	sendResetEmail: async () => {},
	appUrl: "https://app.example.com",
	requireVerification: false,
};

const withHeaders = (headers: Record<string, string>) =>
	new Request(URL_BASE, { method: "POST", headers });
const bearer = (token: string) => withHeaders({ authorization: `Bearer ${token}` });

interface Options {
	config?: Partial<EmailAuthConfig>;
	wrap?: (manager: SessionManager) => SessionManager;
}

async function setup(options: Options = {}) {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const core = createSessionManager({ secret: SECRET }, db);
	const gate = createSignInGate({ db, sessionSecret: SECRET });
	let calls = 0;
	const failOn = new Set<number>();
	const manager: SessionManager = {
		...core,
		async revokeAll(userId) {
			calls += 1;
			if (failOn.has(calls)) throw new Error("store unavailable");
			await core.revokeAll(userId);
		},
	};
	const auth = createEmailAuth(
		{
			...mail,
			signInGate: gate,
			sessionManager: options.wrap?.(manager) ?? manager,
			...options.config,
		},
		db,
	);
	const { user } = await auth.signUp({ email: EMAIL, password: OLD });
	await core.revokeAll(user.id);
	const signIn = async (password = OLD) => (await auth.signIn({ email: EMAIL, password })).session;
	const count = async () =>
		(await db.select().from(sessionRows).where(eq(sessionRows.userId, user.id))).length;
	const change = (request?: Request) =>
		auth.changePassword(user.id, OLD, NEW, request && { request });
	const post = (headers: Record<string, string>) =>
		auth.handleRequest(
			new Request(URL_BASE, {
				method: "POST",
				headers,
				body: JSON.stringify({ userId: user.id, currentPassword: OLD, newPassword: NEW }),
			}),
		);
	const forced = async () => {
		await db.update(users).set({ forcePasswordReset: 1 }).where(eq(users.id, user.id));
		const decision = await gate.evaluate({ userId: user.id, method: "password" });
		if (decision.action !== "password_change_required") throw new Error("expected change");
		return gate.completePasswordChange({ challenge: decision.challenge, newPassword: NEW });
	};
	return { db, core, auth, userId: user.id, signIn, count, change, post, forced, failOn };
}

describe("email plugin change password", () => {
	it("ends every session and issues none without one on the request", async () => {
		const w = await setup();
		await w.signIn();
		await w.core.create(w.userId);
		expect(await w.change()).toEqual({ success: true, session: null });
		expect(await w.count()).toBe(0);
	});

	it("replaces a presented token without extending it", async () => {
		const w = await setup();
		const mine = await w.signIn();
		await w.signIn();
		const end = new Date(Date.now() + 60_000);
		// This module stores milliseconds, so write the raw value drizzle would divide by 1000.
		await w.db
			.update(sessionRows)
			.set({ expiresAt: new Date(end.getTime() * 1000) })
			.where(eq(sessionRows.id, mine.token));
		const result = await w.change(bearer(mine.token));
		expect(result.session?.token).toBeTruthy();
		expect(result.session?.token).not.toBe(mine.token);
		expect(result.session?.expiresAt.getTime()).toBeLessThanOrEqual(end.getTime());
		expect(await w.count()).toBe(1);
	});

	it("issues none for a credential that is not one of the user's sessions", async () => {
		const w = await setup();
		await w.signIn();
		expect((await w.change(bearer("sk_live_not_a_session"))).session).toBeNull();
		expect(await w.count()).toBe(0);
	});

	it("does not accept a core session id as a token", async () => {
		const w = await setup();
		const { session } = await w.core.create(w.userId);
		expect((await w.change(bearer(session.id))).session).toBeNull();
		expect(await w.count()).toBe(0);
	});

	it("replaces a core session cookie over HTTP", async () => {
		const w = await setup();
		const { token, session } = await w.core.create(w.userId);
		const res = await w.post({ cookie: `theauth_session=${token}` });
		const body = (await res?.json()) as { session: { expiresAt: string } };
		expect(body.session).not.toHaveProperty("token");
		expect(await w.core.validate(token)).toBeNull();
		const cookie = res?.headers.getSetCookie()[0] ?? "";
		const issued = decodeURIComponent(cookie.split(";")[0]?.split("=")[1] ?? "");
		const next = await w.core.validate(issued);
		expect(next?.userId).toBe(w.userId);
		expect(next?.expiresAt.getTime()).toBeLessThanOrEqual(session.expiresAt.getTime());
		expect(cookie).toContain("HttpOnly");
		expect(cookie).toContain("Secure");
	});

	it("puts the replacement token in the body for a bearer caller over HTTP", async () => {
		const w = await setup();
		const { token } = await w.core.create(w.userId);
		const res = await w.post({ authorization: `Bearer ${token}` });
		const body = (await res?.json()) as { session: { token: string } };
		expect((await w.core.validate(body.session.token))?.userId).toBe(w.userId);
	});

	it("clears a session cookie it cannot replace", async () => {
		const w = await setup({
			wrap: (manager) => ({
				...manager,
				create: async () => {
					throw new Error("store unavailable");
				},
			}),
		});
		const { token } = await w.core.create(w.userId);
		const res = await w.post({ cookie: `theauth_session=${token}` });
		expect(await res?.json()).toEqual({ success: true, session: null });
		expect(res?.headers.getSetCookie()[0]).toContain("Max-Age=0");
	});

	it("drops a replacement that a session manager let run longer", async () => {
		const w = await setup({
			wrap: (manager) => ({
				...manager,
				// A core release without `notAfter` drops the option.
				create: (userId, metadata) => manager.create(userId, metadata),
			}),
		});
		const { token } = await w.core.create(w.userId);
		expect((await w.change(bearer(token))).session).toBeNull();
		expect(await w.count()).toBe(0);
	});

	it("keeps sessions when revokeSessionsOnPasswordChange is false", async () => {
		const w = await setup({ config: { revokeSessionsOnPasswordChange: false } });
		const mine = await w.signIn();
		expect(await w.change(bearer(mine.token))).toEqual({ success: true });
		expect(await w.count()).toBe(1);
	});

	it("changes nothing when sessions cannot be revoked first", async () => {
		const w = await setup();
		await w.signIn();
		w.failOn.add(1);
		await expect(w.change()).rejects.toThrow("store unavailable");
		expect(await w.signIn(OLD)).toBeTruthy();
	});

	it("leaves no old session alive when the second revocation fails", async () => {
		const w = await setup();
		await w.signIn();
		w.failOn.add(2);
		await expect(w.change()).rejects.toThrow("store unavailable");
		expect(await w.count()).toBe(0);
	});

	it("ends sessions on a forced change", async () => {
		const w = await setup();
		await w.signIn();
		expect(await w.forced()).toMatchObject({ ok: true });
		expect(await w.count()).toBe(0);
	});

	it("keeps sessions on a forced change when the option is false", async () => {
		const w = await setup({ config: { revokeSessionsOnPasswordChange: false } });
		await w.signIn();
		expect(await w.forced()).toMatchObject({ ok: true });
		expect(await w.count()).toBe(1);
	});
});

describe("email plugin endpoint", () => {
	it("replaces the core session that authenticated the request", async () => {
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			auth: { session: { secret: SECRET } },
			plugins: [emailPassword(mail)],
		});
		const sessions = theauth.auth.session;
		if (!sessions) throw new Error("sessions missing");
		const signUp = await theauth.plugins.handleRequest(
			new Request("https://app.example.com/auth/sign-up", {
				method: "POST",
				body: JSON.stringify({ email: EMAIL, password: OLD }),
			}),
		);
		const { user } = (await signUp?.json()) as { user: { id: string } };
		const { token } = await sessions.create(user.id);

		const res = await theauth.plugins.handleRequest(
			new Request(URL_BASE, {
				method: "POST",
				headers: { authorization: `Bearer ${token}` },
				body: JSON.stringify({ currentPassword: OLD, newPassword: NEW }),
			}),
		);

		expect(res?.status).toBe(200);
		const body = (await res?.json()) as { session: { token: string } };
		expect(await sessions.validate(token)).toBeNull();
		expect(await sessions.validate(body.session.token)).not.toBeNull();
		expect(res?.headers.getSetCookie()).toHaveLength(0);
	});
});
