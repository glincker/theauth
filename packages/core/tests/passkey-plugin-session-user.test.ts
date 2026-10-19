import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { passkey } from "../src/auth/passkey-plugin.js";
import { users } from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";

async function setup() {
	const theauth = await createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		auth: { session: { secret: "test-secret-at-least-32-characters-long" } },
		plugins: [passkey({ rpName: "Test", rpId: "localhost", origin: "http://localhost" })],
	});
	const make = async () => {
		const id = randomUUID();
		const now = new Date();
		await theauth.db.insert(users).values({
			id,
			email: `${id}@test.com`,
			name: "T",
			metadata: null,
			createdAt: now,
			updatedAt: now,
		});
		const { token } = await theauth.auth.session.create(id);
		return { id, token };
	};
	return { theauth, victim: await make(), attacker: await make() };
}

const post = (
	theauth: Awaited<ReturnType<typeof setup>>["theauth"],
	path: string,
	token: string,
	body: unknown,
) =>
	theauth.plugins.handleRequest(
		new Request(`http://localhost${path}`, {
			method: "POST",
			headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
			body: JSON.stringify(body),
		}),
	);

describe("passkey registration routes act on the session user", () => {
	it("refuses registration options for another user's id", async () => {
		const { theauth, victim, attacker } = await setup();
		const res = await post(theauth, "/auth/passkey/register/options", attacker.token, {
			userId: victim.id,
		});
		expect(res?.status).toBe(403);
	});

	it("refuses registration verify for another user's id", async () => {
		const { theauth, victim, attacker } = await setup();
		const res = await post(theauth, "/auth/passkey/register/verify", attacker.token, {
			userId: victim.id,
			response: {},
		});
		expect(res?.status).toBe(403);
	});

	it("still issues options for the session user, with or without its own id", async () => {
		const { theauth, attacker } = await setup();
		const own = await post(theauth, "/auth/passkey/register/options", attacker.token, {
			userId: attacker.id,
		});
		expect(own?.status).toBe(200);
		const bare = await post(theauth, "/auth/passkey/register/options", attacker.token, {});
		expect(bare?.status).toBe(200);
	});
});
