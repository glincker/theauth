/** A SCIM email change must not carry the verified flag over to the new address. */
import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { createScimModule } from "../src/auth/scim.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { users } from "../src/db/schema.js";

const BEARER = "test-scim-token-secret";

async function setup() {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const now = new Date();
	await db.insert(users).values({
		id: "u1",
		email: "old@example.com",
		emailVerified: 1,
		createdAt: now,
		updatedAt: now,
	});
	const mod = createScimModule({ bearerToken: BEARER }, db);
	const send = (method: string, body: unknown) =>
		mod.handleRequest(
			new Request("https://api.example.com/scim/v2/Users/u1", {
				method,
				headers: {
					"content-type": "application/scim+json",
					authorization: `Bearer ${BEARER}`,
				},
				body: JSON.stringify(body),
			}),
		);
	const put = (email: string) =>
		send("PUT", { userName: email, emails: [{ value: email, primary: true }] });
	const patch = (email: string) =>
		send("PATCH", {
			schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
			Operations: [{ op: "replace", path: 'emails[type eq "work"].value', value: email }],
		});
	const row = async () => (await db.select().from(users).where(eq(users.id, "u1")))[0];
	return { put, patch, row };
}

describe("SCIM email change", () => {
	for (const method of ["put", "patch"] as const) {
		it(`${method} to another address resets emailVerified`, async () => {
			const t = await setup();
			expect((await t[method]("new@example.com"))?.status).toBe(200);
			expect(await t.row()).toMatchObject({ email: "new@example.com", emailVerified: 0 });
		});

		it(`${method} that only changes the letter case keeps emailVerified`, async () => {
			const t = await setup();
			expect((await t[method]("Old@Example.com"))?.status).toBe(200);
			expect((await t.row())?.emailVerified).toBe(1);
		});
	}
});
