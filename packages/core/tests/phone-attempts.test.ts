/** Phone sign-in guesses stay limited under parallel requests and across resent codes. */
import { describe, expect, it } from "vitest";
import { createPhoneAuthModule } from "../src/auth/phone.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { createSessionManager } from "../src/session/session.js";

const PHONE = "+14155551234";

async function setup() {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const sessions = createSessionManager(
		{ secret: "test-session-secret-that-is-at-least-32-chars!!" },
		db,
	);
	let code = "";
	const mod = createPhoneAuthModule(
		{
			maxAttempts: 5,
			sendSms: async (_phone, sent) => {
				code = sent;
			},
		},
		db,
		sessions,
	);
	const wrong = () => (code === "000000" ? "111111" : "000000");
	return { mod, code: () => code, wrong };
}

describe("phone code attempts", () => {
	it("does not let parallel guesses pass the per code cap", async () => {
		const t = await setup();
		await t.mod.sendCode(PHONE);
		const guesses = Array.from({ length: 20 }, () => t.wrong());
		const results = await Promise.all(
			[...guesses, t.code()].map((guess) => t.mod.verifyCode(PHONE, guess)),
		);
		expect(results.every((result) => result === null)).toBe(true);
	});

	it("keeps a per number budget when new codes are sent", async () => {
		const t = await setup();
		for (let round = 0; round < 2; round++) {
			await t.mod.sendCode(PHONE);
			for (let i = 0; i < 5; i++) await t.mod.verifyCode(PHONE, t.wrong());
		}
		await t.mod.sendCode(PHONE);
		expect(await t.mod.verifyCode(PHONE, t.code())).toBeNull();
	});

	it("clears the budget after a correct code", async () => {
		const t = await setup();
		for (let round = 0; round < 4; round++) {
			await t.mod.sendCode(PHONE);
			for (let i = 0; i < 3; i++) await t.mod.verifyCode(PHONE, t.wrong());
			expect(await t.mod.verifyCode(PHONE, t.code())).not.toBeNull();
		}
	});

	it("signs in once when the right code arrives twice at the same time", async () => {
		const t = await setup();
		await t.mod.sendCode(PHONE);
		const results = await Promise.all([0, 1].map(() => t.mod.verifyCode(PHONE, t.code())));
		expect(results.filter((result) => result !== null)).toHaveLength(1);
	});
});
