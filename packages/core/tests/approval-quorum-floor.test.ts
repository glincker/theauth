/** The admin API caller can raise the configured quorum, never lower it. */
import { describe, expect, it } from "vitest";
import { adminApi } from "../src/admin-api/index.js";
import type { ApprovalConfig } from "../src/approval/approval.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { agents, users } from "../src/db/schema.js";
import type { PluginEndpoint } from "../src/plugin/types.js";

async function opener(approval: ApprovalConfig) {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const now = new Date();
	const stamps = { createdAt: now, updatedAt: now };
	await db.insert(users).values({ id: "admin1", email: "a@example.com", name: "a", ...stamps });
	await db.insert(agents).values({
		id: "sys",
		ownerId: "admin1",
		name: "system",
		type: "autonomous",
		status: "active",
		tokenHash: "h",
		tokenPrefix: "p",
		...stamps,
	});
	const endpoints: PluginEndpoint[] = [];
	await adminApi({
		enabled: true,
		adminUserIds: ["admin1"],
		systemAgentId: "sys",
		approval,
	}).init?.({
		db,
		config: {} as never,
		addEndpoint: (ep) => endpoints.push(ep),
		addMigration: () => undefined,
		sessionManager: null,
	});
	const open = endpoints.find((e) => e.method === "POST" && e.path === "/approvals");
	return async (action: string, requiredApprovals?: number) => {
		const res = await open?.handler(
			new Request("http://localhost/approvals", {
				method: "POST",
				headers: { "Content-Type": "application/json", authorization: "Bearer t" },
				body: JSON.stringify({ action, resource: "agent:abc", requiredApprovals }),
			}),
			{ db, getSession: async () => null, getUser: async () => ({ id: "admin1" }) },
		);
		return ((await res?.json()) as { requiredApprovals: number }).requiredApprovals;
	};
}

describe("admin api quorum floor", () => {
	it("keeps the configured number when the body asks for fewer", async () => {
		const open = await opener({ requiredApprovals: 3 });
		expect(await open("admin:x", 1)).toBe(3);
		expect(await open("admin:x")).toBe(3);
		expect(await open("admin:x", 4)).toBe(4);
	});

	it("applies the per action quorum function too", async () => {
		const open = await opener({ quorum: ({ action }) => (action === "admin:big" ? 2 : null) });
		expect(await open("admin:big", 1)).toBe(2);
		expect(await open("admin:small", 1)).toBe(1);
	});
});
