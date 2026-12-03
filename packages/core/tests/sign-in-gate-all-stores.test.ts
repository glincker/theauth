import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { createSignInGate } from "../src/auth/sign-in-gate.js";
import type { PasswordChangeOutcome } from "../src/auth/sign-in-gate-types.js";
import { users } from "../src/db/schema.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";

async function forced(second: PasswordChangeOutcome) {
	const { db } = await sessionFixture(["u"]);
	await db.update(users).set({ forcePasswordReset: 1 }).where(eq(users.id, "u"));
	const gate = createSignInGate({ db, sessionSecret: TEST_SESSION_SECRET });
	const written: string[] = [];
	gate.registerPasswordChanger(async () => {
		written.push("first");
		return "changed";
	});
	gate.registerPasswordChanger(async () => {
		written.push("second");
		return second;
	});
	const decision = await gate.evaluate({ userId: "u", method: "password" });
	if (decision.action !== "password_change_required") throw new Error("expected change");
	const done = await gate.completePasswordChange({
		challenge: decision.challenge,
		newPassword: "NewPassword456",
	});
	const user = (await db.select().from(users).where(eq(users.id, "u")))[0];
	return { done, written, stillForced: user?.forcePasswordReset === 1 };
}

describe("forced password change with several password stores", () => {
	it("rewrites every store that has an account", async () => {
		const { done, written, stillForced } = await forced("changed");
		expect(written).toEqual(["first", "second"]);
		expect(done.ok).toBe(true);
		expect(stillForced).toBe(false);
	});

	it("stays forced when any store refuses the password", async () => {
		const { done, stillForced } = await forced({ error: "too weak" });
		expect(done).toMatchObject({ ok: false, reason: "rejected", message: "too weak" });
		expect(stillForced).toBe(true);
	});
});
