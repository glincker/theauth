import { describe, expect, it, vi } from "vitest";
import { eq } from "../../../core/node_modules/drizzle-orm/index.js";
import { createDatabase } from "../../../core/src/db/database.js";
import { createTables } from "../../../core/src/db/migrations.js";
import { users } from "../../../core/src/db/schema.js";
import { createEmailAuth } from "../src/email-auth.js";
import { ErrorCodes } from "../src/errors.js";
import * as password from "../src/password.js";

vi.mock("@glinr/theauth", () => import("../../../core/src/index.js"));

async function setup(requireVerification: boolean) {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const auth = createEmailAuth(
		{
			sendVerificationEmail: async () => {},
			sendResetEmail: async () => {},
			appUrl: "https://app.example.com",
			requireVerification,
		},
		db,
	);
	return { db, auth };
}

const input = { email: "a@example.com", password: "Password123" };

describe("email sign-in defaults", () => {
	it("issues no session at sign-up while verification is required", async () => {
		const { auth } = await setup(true);
		const result = await auth.signUp(input);
		expect(result).toMatchObject({ token: "", verificationRequired: true });
	});

	it("refuses a banned user", async () => {
		const { db, auth } = await setup(false);
		const { user } = await auth.signUp(input);
		await db.update(users).set({ banned: 1 }).where(eq(users.id, user.id));
		await expect(auth.signIn(input)).rejects.toMatchObject({ code: ErrorCodes.USER_BANNED });
	});

	it("does the password work for an unknown address too", async () => {
		const { auth } = await setup(false);
		const spy = vi.spyOn(password, "verifyPassword");
		await expect(auth.signIn(input)).rejects.toThrow();
		expect(spy).toHaveBeenCalledTimes(1);
		spy.mockRestore();
	});
});
