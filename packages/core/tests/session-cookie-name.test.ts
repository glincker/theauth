import { describe, expect, it } from "vitest";
import {
	passwordChangeResponse,
	replaceSessionsAfterPasswordChange,
} from "../src/auth/password-change-sessions.js";
import { users } from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";

describe("plugin routes use the configured session cookie name", () => {
	async function setup() {
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			auth: { session: { secret: TEST_SESSION_SECRET, cookieName: "app_sid" } },
		});
		const now = new Date();
		await theauth.db
			.insert(users)
			.values({ id: "u", email: "u@example.com", createdAt: now, updatedAt: now });
		const created = await theauth.auth.session?.create("u");
		const send = (method: string, path: string, cookie: string) =>
			theauth.plugins.handleRequest(
				new Request(`http://localhost${path}`, { method, headers: { cookie } }),
			);
		return { theauth, token: created?.token ?? "", send };
	}

	it("reads the session from it", async () => {
		const { send, token } = await setup();
		expect((await send("GET", "/auth/session", `app_sid=${token}`))?.status).toBe(200);
	});

	it("revokes and clears it on sign-out", async () => {
		const { send, token, theauth } = await setup();
		const res = await send("POST", "/auth/sign-out", `app_sid=${token}`);
		expect(res?.headers.get("set-cookie")).toMatch(/^app_sid=;/);
		expect(await theauth.auth.session?.validate(token)).toBeNull();
	});
});

describe("replacement session after a password change", () => {
	const bearer = (token: string) =>
		new Request("https://app.example.com/x", { headers: { authorization: `Bearer ${token}` } });

	it("keeps the metadata of the session it replaces", async () => {
		const { sessions, tokenFor } = await sessionFixture(["u"]);
		const token = await tokenFor("u", { sid: "idp-session" });
		const next = await replaceSessionsAfterPasswordChange(sessions, "u", bearer(token));
		expect((await sessions.validate(next?.token ?? ""))?.metadata).toEqual({ sid: "idp-session" });
	});

	it("sets no cookie for a bearer caller", () => {
		const session = { token: "t", expiresAt: new Date(Date.now() + 1000) };
		for (const result of [
			{ success: true, session },
			{ success: true, session: null },
		]) {
			const res = passwordChangeResponse(result, bearer("x"));
			expect(res.headers.getSetCookie()).toHaveLength(0);
		}
	});
});
