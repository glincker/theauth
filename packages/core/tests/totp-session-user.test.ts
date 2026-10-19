import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { createTotpModule } from "../src/auth/totp.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { totpRecords, users } from "../src/db/schema.js";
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
	const totp = createTotpModule({}, db, sessions);
	const attacker = await sessions.create("attacker");
	const post = (path: string, body: unknown, token?: string) =>
		totp.handleRequest(
			new Request(`http://localhost${path}`, {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					...(token ? { Authorization: `Bearer ${token}` } : {}),
				},
				body: JSON.stringify(body),
			}),
		);
	return { db, post, attackerToken: attacker.token };
}

describe("headless TOTP routes act on the session user", () => {
	it("refuses every route without a session", async () => {
		const { db, post } = await setup();
		for (const path of ["setup", "enable", "verify", "disable", "backup-codes"]) {
			const res = await post(`/auth/2fa/${path}`, { userId: "victim", code: "123456" });
			expect(res?.status, path).toBe(401);
		}
		expect(
			await db.select().from(totpRecords).where(eq(totpRecords.userId, "victim")),
		).toHaveLength(0);
	});

	it("ignores a body userId and sets up the session user", async () => {
		const { db, post, attackerToken } = await setup();
		const res = await post("/auth/2fa/setup", { userId: "victim" }, attackerToken);
		expect(res?.status).toBe(200);
		expect(
			await db.select().from(totpRecords).where(eq(totpRecords.userId, "victim")),
		).toHaveLength(0);
		expect(
			await db.select().from(totpRecords).where(eq(totpRecords.userId, "attacker")),
		).toHaveLength(1);
	});
});
