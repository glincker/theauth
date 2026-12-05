/** A second sign-up for an unverified address must not leave the first caller's password working. */
import { describe, expect, it } from "vitest";
import { createDatabase } from "../../../core/src/db/database.js";
import { createTables } from "../../../core/src/db/migrations.js";
import { createEmailAuth } from "../src/email-auth.js";
import { ErrorCodes } from "../src/errors.js";

const EMAIL = "victim@example.com";
const FIRST = "FirstCaller123";
const SECOND = "SecondCaller123";

async function setup() {
	const verifications: string[] = [];
	const resets: string[] = [];
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const auth = createEmailAuth(
		{
			appUrl: "https://app.example.com",
			sendVerificationEmail: async (_email, token) => {
				verifications.push(token);
			},
			sendResetEmail: async (_email, token) => {
				resets.push(token);
			},
		},
		db,
	);
	const signUp = (password: string) => auth.signUp({ email: EMAIL, password });
	const signIn = (password: string) => auth.signIn({ email: EMAIL, password });
	const verify = () => auth.verifyEmail(verifications[0] ?? "");
	const reset = async (password: string) => {
		await auth.requestReset(EMAIL);
		await auth.resetPassword(resets.at(-1) ?? "", password);
	};
	return { auth, signUp, signIn, verify, reset };
}

describe("sign-up repeated against an unverified account", () => {
	it("drops the stored password and sessions when the second caller used another one", async () => {
		const t = await setup();
		const first = await t.signUp(FIRST);
		await expect(t.signUp(SECOND)).rejects.toMatchObject({ code: ErrorCodes.DUPLICATE_EMAIL });
		await expect(t.verify()).resolves.toEqual({ verified: true, passwordResetRequired: true });
		await expect(t.signIn(FIRST)).rejects.toMatchObject({ code: ErrorCodes.INVALID_CREDENTIALS });
		const presented = new Request("https://app.example.com/auth/change-password", {
			method: "POST",
			headers: { authorization: `Bearer ${first.token}`, "content-type": "application/json" },
			body: JSON.stringify({ currentPassword: FIRST, newPassword: SECOND }),
		});
		expect((await t.auth.handleRequest(presented))?.status).toBe(401);

		await t.reset("OwnerChosen123");
		await expect(t.signIn("OwnerChosen123")).resolves.toBeDefined();
	});

	it("verifies the account and retires the old message when the owner resets first", async () => {
		const t = await setup();
		await t.signUp(FIRST);
		await t.signUp(SECOND).catch(() => undefined);
		await t.reset("OwnerChosen123");
		await expect(t.verify()).rejects.toMatchObject({ code: ErrorCodes.INVALID_TOKEN });
		await expect(t.signIn("OwnerChosen123")).resolves.toBeDefined();
	});

	it("leaves a normal sign-up alone", async () => {
		const t = await setup();
		await t.signUp(FIRST);
		await expect(t.verify()).resolves.toEqual({ verified: true });
		await expect(t.signIn(FIRST)).resolves.toBeDefined();
	});

	it("leaves a repeated sign-up with the same password alone", async () => {
		const t = await setup();
		await t.signUp(FIRST);
		await t.signUp(FIRST).catch(() => undefined);
		await expect(t.verify()).resolves.toEqual({ verified: true });
		await expect(t.signIn(FIRST)).resolves.toBeDefined();
	});

	it("ignores a sign-up against an account that is already verified", async () => {
		const t = await setup();
		await t.signUp(FIRST);
		await t.verify();
		await t.signUp(SECOND).catch(() => undefined);
		await expect(t.signIn(FIRST)).resolves.toBeDefined();
	});
});
