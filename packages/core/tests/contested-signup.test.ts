/** A second sign-up for an unverified address must not leave the first caller's password working. */
import { describe, expect, it } from "vitest";
import { createTheAuthHandler } from "../src/http/index.js";
import { createTheAuth } from "../src/theauth.js";

const SECRET = "test-session-secret-that-is-at-least-32-chars!!";
const BASE = "http://localhost/api/theauth";
const EMAIL = "victim@example.com";
const FIRST = "first caller password";
const SECOND = "second caller password";

async function setup() {
	const verifications: string[] = [];
	const resets: string[] = [];
	const theauth = await createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		auth: { session: { secret: SECRET } },
		emailVerification: {
			sendVerificationEmail: async (_email, token) => {
				verifications.push(token);
			},
			verifyUrl: "https://app.example.com/verify",
		},
		passwordReset: {
			sendResetEmail: async (_email, token) => {
				resets.push(token);
			},
			resetUrl: "https://app.example.com/reset",
		},
		emailPassword: { lockout: false },
	});
	const handler = createTheAuthHandler(theauth, { basePath: "/api/theauth" });
	let ip = 0;
	const call = async (path: string, body: Record<string, unknown>) => {
		ip += 1;
		const res = await handler(
			new Request(`${BASE}${path}`, {
				method: "POST",
				headers: { "content-type": "application/json", "x-forwarded-for": `10.0.0.${ip}` },
				body: JSON.stringify(body),
			}),
		);
		const text = await res.text();
		return {
			status: res.status,
			json: (text ? JSON.parse(text) : null) as Record<string, unknown> | null,
		};
	};
	const signUp = (password: string) => call("/auth/email/sign-up", { email: EMAIL, password });
	const signIn = (password: string) => call("/auth/email/sign-in", { email: EMAIL, password });
	const verify = (token: string | undefined) => call("/auth/email/verify", { token });
	return { theauth, call, signUp, signIn, verify, verifications, resets };
}

describe("sign-up repeated against an unverified account", () => {
	it("drops the stored password when the second caller used another one", async () => {
		const t = await setup();
		await t.signUp(FIRST);
		await t.signUp(SECOND);
		const done = await t.verify(t.verifications.at(-1));
		expect(done.status).toBe(200);
		expect(done.json?.passwordResetRequired).toBe(true);
		expect((await t.signIn(FIRST)).status).toBe(401);
		expect((await t.signIn(SECOND)).status).toBe(401);

		await t.call("/auth/email/forgot-password", { email: EMAIL });
		const reset = await t.call("/auth/email/reset-password", {
			token: t.resets.at(-1),
			password: "owner chosen password",
		});
		expect(reset.status).toBe(200);
		expect((await t.signIn("owner chosen password")).status).toBe(200);
		expect((await t.signIn(FIRST)).status).toBe(401);
	});

	it("stays in force for a message resent afterwards", async () => {
		const t = await setup();
		await t.signUp(FIRST);
		await t.signUp(SECOND);
		await t.call("/auth/email/resend-verification", { email: EMAIL });
		await t.verify(t.verifications.at(-1));
		expect((await t.signIn(FIRST)).status).toBe(401);
	});

	it("keeps a password the owner set by reset before verifying", async () => {
		const t = await setup();
		await t.signUp(FIRST);
		await t.signUp(SECOND);
		const pending = t.verifications.at(-1);
		await t.call("/auth/email/forgot-password", { email: EMAIL });
		await t.theauth.passwordReset?.resetPassword(t.resets.at(-1) ?? "", "owner chosen password");
		await t.verify(pending);
		expect((await t.signIn("owner chosen password")).status).toBe(200);
		expect((await t.signIn(FIRST)).status).toBe(401);
	});

	it("leaves a normal sign-up alone", async () => {
		const t = await setup();
		await t.signUp(FIRST);
		const done = await t.verify(t.verifications.at(-1));
		expect(done.json?.passwordResetRequired).toBeUndefined();
		expect((await t.signIn(FIRST)).status).toBe(200);
	});

	it("leaves a repeated sign-up with the same password alone", async () => {
		const t = await setup();
		await t.signUp(FIRST);
		await t.signUp(FIRST);
		await t.verify(t.verifications.at(-1));
		expect((await t.signIn(FIRST)).status).toBe(200);
	});

	it("ignores a sign-up against an account that is already verified", async () => {
		const t = await setup();
		await t.signUp(FIRST);
		await t.verify(t.verifications.at(-1));
		await t.signUp(SECOND);
		expect((await t.signIn(FIRST)).status).toBe(200);
	});
});
