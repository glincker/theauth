import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { enableAuditChain, insertAuditRow, verifyAuditChain } from "../src/audit/index.js";
import { scrubNul } from "../src/audit/scrub.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { agents, auditLogs, users } from "../src/db/schema.js";

describe("audit NUL scrub", () => {
	it("replaces NUL in strings, array items and object keys, and leaves clean rows alone", () => {
		const clean = { a: "x", b: [1, "y"], c: { d: null } };
		expect(scrubNul(clean)).toBe(clean);
		expect(
			scrubNul({ reason: "a\u0000b", list: ["\u0000"], deep: { "k\u0000": "v\u0000" } }),
		).toEqual({ reason: "a�b", list: ["�"], deep: { "k�": "v�" } });
		const when = new Date(1000);
		expect(scrubNul({ when, text: "\u0000" }).when).toBe(when);
	});

	it("stores and hashes the scrubbed text, so the chain stays verifiable", async () => {
		const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
		await createTables(db, "sqlite");
		const t0 = new Date("2026-10-01T00:00:00Z");
		await db
			.insert(users)
			.values({ id: "u1", email: "u1@example.com", name: "U1", createdAt: t0, updatedAt: t0 });
		await db.insert(agents).values({
			id: "a1",
			ownerId: "u1",
			name: "a1",
			type: "autonomous",
			status: "active",
			tokenHash: "h-a1",
			tokenPrefix: "kv_x",
			metadata: {},
			createdAt: t0,
			updatedAt: t0,
		});
		enableAuditChain(db, { hmacKey: "nul-scrub-key" });
		await insertAuditRow(db, {
			id: "nul-1",
			agentId: "a1",
			userId: "u1",
			action: "execute",
			resource: "mcp:srv:tool\u0000x",
			parameters: { "k\u0000": "v\u0000w" },
			result: "denied",
			reason: "before\u0000after",
			durationMs: 1,
			timestamp: new Date(1_700_000_000_000),
		});
		const verified = await verifyAuditChain(db, { agentId: "a1" }, "nul-scrub-key");
		expect(verified.success && verified.data.ok).toBe(true);
		const [row] = await db.select().from(auditLogs).where(eq(auditLogs.id, "nul-1"));
		expect(row?.reason).toBe("before�after");
		expect(row?.resource).toBe("mcp:srv:tool�x");
	});
});
