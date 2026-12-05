import { describe, expect, it } from "vitest";
import { createDatabase } from "../../../core/src/db/database.js";
import { createTables } from "../../../core/src/db/migrations.js";
import type { Session } from "../../../core/src/session/session.js";
import { createSessionManager } from "../../../core/src/session/session.js";
import { createEmailAuth } from "../src/email-auth.js";

describe("password reset ends sessions through the session manager", () => {
	it("lets the revocation fan-out see them", async () => {
		const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
		await createTables(db, "sqlite");
		const revoked: Session[] = [];
		const sessionManager = createSessionManager(
			{
				secret: "test-session-secret-that-is-at-least-32-chars!!",
				onRevoke: (rows) => void revoked.push(...rows),
			},
			db,
		);
		let resetToken = "";
		const auth = createEmailAuth(
			{
				sendVerificationEmail: async () => {},
				sendResetEmail: async (_email, token) => {
					resetToken = token;
				},
				appUrl: "https://app.example.com",
				requireVerification: false,
				sessionManager,
			},
			db,
		);
		const { user } = await auth.signUp({ email: "a@example.com", password: "Password123" });
		const core = await sessionManager.create(user.id);
		await auth.requestReset("a@example.com");
		await auth.resetPassword(resetToken, "NewPassword456");
		expect(revoked.map((s) => s.id)).toContain(core.session.id);
		expect(await sessionManager.list(user.id)).toEqual([]);
	});
});
