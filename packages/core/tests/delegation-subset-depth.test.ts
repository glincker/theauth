import { describe, expect, it } from "vitest";
import * as schema from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";

async function setup() {
	const theauth = await createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		agents: {
			enabled: true,
			maxPerUser: 10,
			defaultPermissions: [],
			auditAll: false,
			tokenExpiry: "24h",
		},
	});
	theauth.db
		.insert(schema.users)
		.values({
			id: "user-1",
			email: "test@example.com",
			name: "Test User",
			createdAt: new Date(),
			updatedAt: new Date(),
		})
		.run();
	return theauth;
}

describe("delegation resource subset", () => {
	it("refuses a deeper resource under an exact parent grant", async () => {
		const theauth = await setup();
		const parent = await theauth.agent.create({
			ownerId: "user-1",
			name: "parent",
			type: "autonomous",
			permissions: [{ resource: "tool:db", actions: ["read"] }],
		});
		const child = await theauth.agent.create({
			ownerId: "user-1",
			name: "child",
			type: "delegated",
			permissions: [],
		});
		await expect(
			theauth.delegate({
				fromAgent: parent.id,
				toAgent: child.id,
				permissions: [{ resource: "tool:db:secrets", actions: ["read"] }],
				expiresAt: new Date(Date.now() + 60 * 60 * 1000),
			}),
		).rejects.toMatchObject({ code: "DELEGATION_PERMISSION_SUBSET" });
	});

	it("still delegates the same resource and a deeper one under a wildcard", async () => {
		const theauth = await setup();
		const parent = await theauth.agent.create({
			ownerId: "user-1",
			name: "parent",
			type: "autonomous",
			permissions: [
				{ resource: "tool:db", actions: ["read"] },
				{ resource: "tool:files:*", actions: ["read"] },
			],
		});
		const child = await theauth.agent.create({
			ownerId: "user-1",
			name: "child",
			type: "delegated",
			permissions: [],
		});
		const chain = await theauth.delegate({
			fromAgent: parent.id,
			toAgent: child.id,
			permissions: [
				{ resource: "tool:db", actions: ["read"] },
				{ resource: "tool:files:docs:a", actions: ["read"] },
			],
			expiresAt: new Date(Date.now() + 60 * 60 * 1000),
		});
		expect(chain.id).toBeDefined();
	});
});
