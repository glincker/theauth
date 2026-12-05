import { describe, expect, it } from "vitest";
import {
	passwordChangeResponse,
	replaceSessionsAfterPasswordChange,
} from "../src/auth/password-change-sessions.js";
import { sessionFixture } from "./session-fixture.js";

describe("replacement session after a password change", () => {
	const bearer = (token: string) =>
		new Request("https://app.example.com/x", { headers: { authorization: `Bearer ${token}` } });

	it("keeps the metadata of the session it replaces", async () => {
		const { sessions, tokenFor } = await sessionFixture(["u"]);
		const token = await tokenFor("u", { sid: "idp-session" });
		const next = await replaceSessionsAfterPasswordChange(sessions, "u", bearer(token));
		expect((await sessions.validate(next?.token ?? ""))?.metadata).toMatchObject({
			sid: "idp-session",
		});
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
