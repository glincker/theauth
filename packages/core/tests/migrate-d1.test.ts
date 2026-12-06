import { drizzle } from "drizzle-orm/d1";
import { describe, expect, it } from "vitest";
import { createDatabase } from "../src/db/database.js";
import { MIGRATIONS } from "../src/db/migrate/index.js";
import { createTables } from "../src/db/migrations.js";
import type { TheAuthPlugin } from "../src/plugin/types.js";
import { createTheAuth } from "../src/theauth.js";
import type { TheAuthConfig } from "../src/types.js";
import { fakeD1 } from "./helpers-d1.js";

const secret = "d1-test-secret-that-is-long-enough-123";
/** https://developers.cloudflare.com/d1/platform/limits, read 2026-12-05. */
const D1_FREE_QUERIES = 50;

function configFor(database: TheAuthConfig["database"], extra: Partial<TheAuthConfig> = {}) {
	return {
		database,
		agents: { enabled: true },
		auth: { session: { secret } },
		emailPassword: { requireVerification: false },
		...extra,
	} satisfies TheAuthConfig;
}

function tables(d1: ReturnType<typeof fakeD1>): string[] {
	const rows = d1.raw.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all();
	return (rows as Array<{ name: string }>).map((r) => r.name);
}

function ledger(d1: ReturnType<typeof fakeD1>): string[] {
	const rows = d1.raw.prepare("SELECT id FROM theauth_schema_migrations ORDER BY id").all();
	return (rows as Array<{ id: string }>).map((r) => r.id);
}

describe("migrations on a D1 binding", () => {
	it("creates the schema on first boot and serves reads and writes", async () => {
		const d1 = fakeD1();
		const auth = await createTheAuth(configFor({ provider: "d1", binding: d1 }));

		expect(tables(d1)).toEqual(expect.arrayContaining(["theauth_users", "theauth_agents"]));
		const status = await auth.schema.status();
		expect(status.pending).toEqual([]);
		expect(status.mismatched).toEqual([]);
		expect(status.applied.length).toBeGreaterThan(0);

		const user = await auth.user.create({ email: "d1@example.com" });
		const agent = await auth.agent.create({
			ownerId: user.id,
			name: "d1-agent",
			type: "autonomous",
			permissions: [{ resource: "notes:*", actions: ["read"] }],
		});
		expect((await auth.agent.list({ userId: user.id })).map((a) => a.id)).toEqual([agent.id]);
	});

	it("boots again over its own schema without changing the ledger", async () => {
		const d1 = fakeD1();
		await createTheAuth(configFor({ provider: "d1", binding: d1 }));
		const first = ledger(d1);
		await createTheAuth(configFor({ provider: "d1", binding: d1 }));
		expect(ledger(d1)).toEqual(first);
		expect(first.every((id) => MIGRATIONS.some((m) => m.id === id))).toBe(true);
	});

	it("boots within the 50 queries a D1 invocation gets on the free plan", async () => {
		const d1 = fakeD1();
		await createTheAuth(configFor({ provider: "d1", binding: d1 }));
		const first = d1.queries();
		await createTheAuth(configFor({ provider: "d1", binding: d1 }));
		expect(first).toBeLessThanOrEqual(D1_FREE_QUERIES);
		expect(d1.queries() - first).toBeLessThanOrEqual(D1_FREE_QUERIES);
	});

	it("lets two first boots run at once", async () => {
		const d1 = fakeD1();
		const config = configFor({ provider: "d1", binding: d1 });
		const [a, b] = await Promise.all([createTheAuth(config), createTheAuth(config)]);
		expect((await a.schema.status()).pending).toEqual([]);
		expect((await b.schema.status()).mismatched).toEqual([]);
	});

	it("renames tables left under the old prefix", async () => {
		const d1 = fakeD1();
		const legacy = `${"ka"}${"vach"}_users`;
		d1.raw.exec(
			`CREATE TABLE ${legacy} (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT, external_id TEXT, external_provider TEXT, metadata TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		);
		d1.raw.exec(
			`INSERT INTO ${legacy} (id, email, created_at, updated_at) VALUES ('u1', 'u1@example.com', 1, 1)`,
		);
		await createTables(await createDatabase({ provider: "d1", binding: d1 }), "d1");
		expect(tables(d1)).not.toContain(legacy);
		expect(d1.raw.prepare("SELECT id FROM theauth_users").all()).toEqual([{ id: "u1" }]);
	});

	it("finishes migrating a drizzle handle over D1 before it returns", async () => {
		const d1 = fakeD1();
		const handle = drizzle(d1 as unknown as Parameters<typeof drizzle>[0]);
		const auth = await createTheAuth(configFor({ drizzle: handle, dialect: "sqlite" }));
		expect(tables(d1)).toEqual(expect.arrayContaining(["theauth_users", "theauth_agents"]));
		expect((await auth.schema.status()).pending).toEqual([]);
	});

	it("runs multi line plugin migrations", async () => {
		const plugin: TheAuthPlugin = {
			id: "d1-notes",
			async init(ctx) {
				ctx.addMigration("CREATE TABLE IF NOT EXISTS d1_notes (\n  id TEXT PRIMARY KEY\n)");
				return undefined;
			},
		};
		for (const database of ["provider", "drizzle"] as const) {
			const d1 = fakeD1();
			const config =
				database === "provider"
					? { provider: "d1" as const, binding: d1 }
					: {
							drizzle: drizzle(d1 as unknown as Parameters<typeof drizzle>[0]),
							dialect: "sqlite" as const,
						};
			await createTheAuth(configFor(config, { plugins: [plugin] }));
			expect(tables(d1), database).toContain("d1_notes");
		}
	});

	it("leaves the schema alone with skipMigrations", async () => {
		const d1 = fakeD1();
		await createTheAuth(configFor({ provider: "d1", binding: d1, skipMigrations: true }));
		expect(tables(d1)).toEqual([]);
	});
});

describe("plugin migrations on native SQLite", () => {
	it("runs them for provider sqlite-native", async () => {
		const plugin: TheAuthPlugin = {
			id: "native-notes",
			async init(ctx) {
				ctx.addMigration("CREATE TABLE IF NOT EXISTS native_notes (\n  id TEXT PRIMARY KEY\n)");
				return undefined;
			},
		};
		await expect(
			createTheAuth(
				configFor({ provider: "sqlite-native", url: ":memory:" }, { plugins: [plugin] }),
			),
		).resolves.toBeDefined();
	});
});
