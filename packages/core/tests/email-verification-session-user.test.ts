import { describe, expect, it, vi } from "vitest";
import { createEmailVerificationModule } from "../src/auth/email-verification.js";
import { createOneTimeTokenModule } from "../src/auth/one-time-token.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { users } from "../src/db/schema.js";
import { createSessionManager } from "../src/session/session.js";

async function setup() {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const now = new Date();
	for (const id of ["victim", "attacker"]) {
		await db
			.insert(users)
			.values({ id, email: `${id}@example.com`, createdAt: now, updatedAt: now });
	}
	const sessions = createSessionManager(
		{ secret: "test-session-secret-that-is-at-least-32-chars!!" },
		db,
	);
	const send = vi.fn().mockResolvedValue(undefined);
	const mod = createEmailVerificationModule(
		{ sendVerificationEmail: send, verifyUrl: "https://app.example.com/verify" },
		db,
		createOneTimeTokenModule({}, db),
		sessions,
	);
	const attacker = await sessions.create("attacker");
	const post = (body: unknown, token?: string) =>
		mod.handleRequest(
			new Request("http://localhost/auth/verify-email/send", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					...(token ? { Authorization: `Bearer ${token}` } : {}),
				},
				body: JSON.stringify(body),
			}),
		);
	const confirm = (token: string) =>
		mod.handleRequest(
			new Request("http://localhost/auth/verify-email/confirm", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ token }),
			}),
		);
	return { post, confirm, send, attackerToken: attacker.token };
}

describe("verify-email send route acts on the session user", () => {
	it("refuses without a session and sends nothing", async () => {
		const { post, send } = await setup();
		const res = await post({ userId: "victim", email: "victim@example.com" });
		expect(res?.status).toBe(401);
		expect(send).not.toHaveBeenCalled();
	});

	it("ignores a body userId: the token is bound to the session user", async () => {
		const { post, confirm, send, attackerToken } = await setup();
		const res = await post({ userId: "victim", email: "attacker@example.com" }, attackerToken);
		expect(res?.status).toBe(204);
		expect(send).toHaveBeenCalledOnce();
		const confirmed = await confirm(send.mock.calls[0]?.[1] as string);
		const body = (await confirmed?.json()) as { userId: string };
		expect(body.userId).toBe("attacker");
	});

	it("refuses an email address that is not the session user's", async () => {
		const { post, send, attackerToken } = await setup();
		const res = await post(
			{ userId: "attacker", email: "someone-else@example.com" },
			attackerToken,
		);
		expect(res?.status).toBe(400);
		expect(send).not.toHaveBeenCalled();
	});
});
