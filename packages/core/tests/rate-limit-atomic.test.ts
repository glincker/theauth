import { describe, expect, it } from "vitest";
import * as schema from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";

const LIMIT = 10;

describe("maxCallsPerHour budget", () => {
	it("never admits more than the limit among parallel calls", async () => {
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
				email: "rl@example.com",
				name: "RL",
				createdAt: new Date(),
				updatedAt: new Date(),
			})
			.run();
		const agent = await theauth.agent.create({
			ownerId: "user-1",
			name: "rate-limited",
			type: "autonomous",
			permissions: [
				{
					resource: "mcp:rl:*",
					actions: ["execute"],
					constraints: { maxCallsPerHour: LIMIT },
				},
			],
		});
		const call = () => theauth.authorize(agent.id, { action: "execute", resource: "mcp:rl:go" });
		const results = await Promise.all(Array.from({ length: 24 }, call));
		const admitted = results.filter((r) => r.allowed).length;
		expect(admitted).toBeLessThanOrEqual(LIMIT);
		expect(admitted).toBeGreaterThan(0);

		// Refused callers hand their slot back, so the counter holds exactly the admitted calls.
		let more = 0;
		for (let i = 0; i < LIMIT + 2; i++) if ((await call()).allowed) more += 1;
		expect(admitted + more).toBe(LIMIT);
	});
});
