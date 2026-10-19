import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { additionalFields } from "../src/auth/additional-fields.js";
import { users } from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";

async function setup() {
	const theauth = await createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		auth: { session: { secret: "test-secret-at-least-32-characters-long" } },
		plugins: [additionalFields({ user: { plan: { type: "string", required: false } } })],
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

describe("additional fields routes act on the session user", () => {
	it("does not read another user's fields", async () => {
		const { theauth, victim, attacker } = await setup();
		const res = await theauth.plugins.handleRequest(
			new Request(`http://localhost/auth/users/fields?userId=${victim.id}`, {
				headers: { Authorization: `Bearer ${attacker.token}` },
			}),
		);
		expect(res?.status).toBe(403);
	});

	it("does not write another user's fields", async () => {
		const { theauth, victim, attacker } = await setup();
		const res = await theauth.plugins.handleRequest(
			new Request("http://localhost/auth/users/fields", {
				method: "PUT",
				headers: { Authorization: `Bearer ${attacker.token}`, "Content-Type": "application/json" },
				body: JSON.stringify({ userId: victim.id, fields: { plan: "pro" } }),
			}),
		);
		expect(res?.status).toBe(403);
	});

	it("still reads and writes the session user's own fields", async () => {
		const { theauth, attacker } = await setup();
		const put = await theauth.plugins.handleRequest(
			new Request("http://localhost/auth/users/fields", {
				method: "PUT",
				headers: { Authorization: `Bearer ${attacker.token}`, "Content-Type": "application/json" },
				body: JSON.stringify({ userId: attacker.id, fields: { plan: "pro" } }),
			}),
		);
		expect(put?.status).toBe(200);
		const get = await theauth.plugins.handleRequest(
			new Request(`http://localhost/auth/users/fields?userId=${attacker.id}`, {
				headers: { Authorization: `Bearer ${attacker.token}` },
			}),
		);
		const body = (await get?.json()) as { fields: Record<string, unknown> };
		expect(body.fields.plan).toBe("pro");
	});
});
