/** The built-in change-password route acts on the session user only. */

import { describe, expect, it } from "vitest";
import { createDatabase } from "../../../core/src/db/database.js";
import { createTables } from "../../../core/src/db/migrations.js";
import { createSessionManager } from "../../../core/src/session/session.js";
import { createEmailAuth } from "../src/email-auth.js";

const SECRET = "test-session-secret-that-is-at-least-32-chars!!";
const OLD = "Password123";
const NEW = "NewPassword456";

async function setup() {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const sessionManager = createSessionManager({ secret: SECRET, cookieName: "app_sid" }, db);
	const auth = createEmailAuth(
		{
			sendVerificationEmail: async () => {},
			sendResetEmail: async () => {},
			appUrl: "https://app.example.com",
			requireVerification: false,
			sessionManager,
		},
		db,
	);
	const victim = (await auth.signUp({ email: "victim@example.com", password: OLD })).user;
	const attacker = await auth.signUp({ email: "attacker@example.com", password: OLD });
	const post = (headers: Record<string, string>, body: Record<string, unknown>) =>
		auth.handleRequest(
			new Request("https://app.example.com/auth/change-password", {
				method: "POST",
				headers,
				body: JSON.stringify(body),
			}),
		);
	const canSignIn = (email: string, password: string) =>
		auth.signIn({ email, password }).then(
			() => true,
			() => false,
		);
	return { auth, sessionManager, victim, attacker, post, canSignIn };
}

const change = { currentPassword: OLD, newPassword: NEW };

describe("POST /auth/change-password on the built-in handler", () => {
	it("refuses a request without a valid session", async () => {
		const { post, victim, canSignIn } = await setup();
		for (const headers of [{}, { authorization: "Bearer nope" }, { cookie: "app_sid=nope" }]) {
			const res = await post(headers, { userId: victim.id, ...change });
			expect(res?.status).toBe(401);
		}
		expect(await canSignIn("victim@example.com", OLD)).toBe(true);
	});

	it("ignores a body userId and changes the session user", async () => {
		const { post, victim, attacker, canSignIn } = await setup();
		const res = await post(
			{ authorization: `Bearer ${attacker.token}` },
			{ userId: victim.id, ...change },
		);
		expect(res?.status).toBe(200);
		expect(await canSignIn("victim@example.com", OLD)).toBe(true);
		expect(await canSignIn("attacker@example.com", NEW)).toBe(true);
	});

	it("accepts a session manager token from its cookie", async () => {
		const { post, sessionManager, victim, canSignIn } = await setup();
		const { token } = await sessionManager.create(victim.id);
		const res = await post({ cookie: `app_sid=${token}` }, change);
		expect(res?.status).toBe(200);
		expect(await canSignIn("victim@example.com", NEW)).toBe(true);
	});

	it("limits attempts per signed-in user", async () => {
		const { post, sessionManager, victim } = await setup();
		const { token } = await sessionManager.create(victim.id);
		const statuses: number[] = [];
		for (let i = 0; i < 11; i++) {
			const res = await post(
				{ authorization: `Bearer ${token}` },
				{ currentPassword: "Wrong-password1", newPassword: NEW },
			);
			statuses.push(res?.status ?? 0);
		}
		expect(statuses.slice(0, 10)).not.toContain(429);
		expect(statuses[10]).toBe(429);
	});
});
