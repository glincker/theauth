import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { createPasskeyModule } from "../src/auth/passkey.js";
import { passkeyChallenges, passkeyCredentials } from "../src/db/schema.js";
import { sessionFixture } from "./session-fixture.js";

async function setup() {
	const fx = await sessionFixture(["victim", "attacker"]);
	const passkey = createPasskeyModule(
		{ rpName: "Test", rpId: "localhost", origin: "http://localhost" },
		fx.db,
		fx.sessions,
	);
	await fx.db.insert(passkeyCredentials).values({
		id: "pk_victim",
		userId: "victim",
		credentialId: "cred_victim",
		publicKey: "key",
		counter: 0,
		createdAt: new Date(),
		lastUsedAt: new Date(),
	});
	const call = fx.caller(passkey.handleRequest);
	return { ...fx, passkey, call };
}

describe("headless passkey routes act on the session user", () => {
	it("refuses register, list and delete without a session", async () => {
		const { db, call } = await setup();
		const attempts = [
			call("POST", "/auth/passkey/register/options", { userId: "victim", userName: "v" }),
			call("POST", "/auth/passkey/register/verify", { userId: "victim", response: {} }),
			call("GET", "/auth/passkey/credentials?userId=victim"),
			call("DELETE", "/auth/passkey/credentials/cred_victim", { userId: "victim" }),
		];
		for (const res of await Promise.all(attempts)) expect(res?.status).toBe(401);
		expect(await db.select().from(passkeyChallenges)).toHaveLength(0);
		expect(await db.select().from(passkeyCredentials)).toHaveLength(1);
	});

	it("ignores a caller supplied userId", async () => {
		const { db, call, tokenFor } = await setup();
		const token = await tokenFor("attacker");

		const options = await call(
			"POST",
			"/auth/passkey/register/options",
			{ userId: "victim", userName: "a" },
			token,
		);
		expect(options?.status).toBe(200);
		const challenges = await db.select().from(passkeyChallenges);
		expect(challenges.map((c) => c.userId)).toEqual(["attacker"]);

		const list = await call("GET", "/auth/passkey/credentials?userId=victim", undefined, token);
		expect(await list?.json()).toEqual({ credentials: [] });

		await call("DELETE", "/auth/passkey/credentials/cred_victim", { userId: "victim" }, token);
		expect(
			await db.select().from(passkeyCredentials).where(eq(passkeyCredentials.userId, "victim")),
		).toHaveLength(1);
	});

	it("answers 401 when no session manager is wired", async () => {
		const { db } = await setup();
		const passkey = createPasskeyModule(
			{ rpName: "Test", rpId: "localhost", origin: "http://localhost" },
			db,
		);
		const res = await passkey.handleRequest(
			new Request("http://localhost/auth/passkey/credentials?userId=victim"),
		);
		expect(res?.status).toBe(401);
	});
});
