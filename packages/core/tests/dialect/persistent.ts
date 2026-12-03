/** Persistent sessions against a real server: the conformance suite, migration 0016 and two pools. */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { compareCodeUnits } from "../../src/compare.js";
import type { Database, ProviderDatabaseConfig } from "../../src/db/database.js";
import { createDatabase } from "../../src/db/database.js";
import { createExecutor } from "../../src/db/migrate/executor.js";
import { getSchemaStatus, runMigrations } from "../../src/db/migrate/index.js";
import type { SqlExecutor } from "../../src/db/migrate/types.js";
import { ensureSchema } from "../../src/db/migrations.js";
import { sessionFamilies } from "../../src/db/schema.js";
import type { TheAuthConfig } from "../../src/types.js";
import type { Scenario } from "../persistent/harness.js";
import { runScenario } from "../persistent/harness.js";
import type { Backend } from "../persistent/world.js";
import {
	call,
	createUser,
	createWorld,
	passwordSignIn,
	REMEMBER_COOKIE,
} from "../persistent/world.js";
import { closeDatabase } from "./core-boot.js";
import { dropAll } from "./reset.js";

type Provider = "postgres" | "mysql";

const SCENARIOS = join(__dirname, "..", "conformance", "persistent-sessions", "scenarios");
const SECRET = "dialect-persistent-secret-at-least-32-chars";

/** A database of its own, so the other dialect suites can run at the same time. */
async function ownDatabase(provider: Provider, url: string): Promise<string> {
	const target = new URL(url);
	const name = `${target.pathname.slice(1)}_persist`;
	const server = await createDatabase(configFor(provider, url));
	try {
		await createExecutor(server, provider).run(`CREATE DATABASE ${name}`);
	} catch (error) {
		if (!/already exists|database exists/i.test(String((error as Error).cause ?? error)))
			throw error;
	} finally {
		await closeDatabase(server);
	}
	target.pathname = `/${name}`;
	return target.toString();
}

const configFor = (provider: Provider, url: string) =>
	({
		provider,
		url,
		...(provider === "mysql" && { experimental: true }),
	}) as ProviderDatabaseConfig;

export function definePersistentDialectSuite(provider: Provider, url: string | undefined): void {
	describe.skipIf(!url)(`persistent sessions on ${provider}`, { timeout: 120_000 }, () => {
		let database: ProviderDatabaseConfig;
		const opened: Database[] = [];

		const open = async (): Promise<Database> => {
			const db = await createDatabase(database);
			opened.push(db);
			return db;
		};
		const backend = (): Backend => ({ database, open });

		async function reset(): Promise<SqlExecutor> {
			const exec = createExecutor(await open(), provider);
			await dropAll(exec);
			return exec;
		}

		const config = (persistent: boolean, skipMigrations = false): TheAuthConfig => ({
			database: { ...database, skipMigrations },
			auth: {
				session: { secret: SECRET, ...(persistent && { persistent: { secret: SECRET } }) },
			},
		});

		beforeAll(async () => {
			database = configFor(provider, await ownDatabase(provider, url as string));
		});
		afterEach(async () => {
			for (const db of opened.splice(0)) await closeDatabase(db);
		});
		afterAll(async () => {
			await reset();
			for (const db of opened.splice(0)) await closeDatabase(db);
		});

		it("applies 0016 only once the feature is on, and reruns cleanly", async () => {
			const exec = await reset();
			const db = await open();
			await runMigrations(db, provider, { config: config(false) });
			expect((await getSchemaStatus(db, provider, config(false))).pending).toEqual([]);
			await expect(exec.all("SELECT id FROM theauth_session_families")).rejects.toThrow();
			await expect(ensureSchema(db, config(true, true))).rejects.toThrow(/0016/);

			expect((await runMigrations(db, provider, { config: config(true) })).applied).toEqual([
				"0016",
			]);
			expect((await runMigrations(db, provider, { config: config(true) })).applied).toEqual([]);
			await expect(ensureSchema(db, config(true, true))).resolves.toBeUndefined();
			expect(await db.select().from(sessionFamilies)).toEqual([]);
		});

		it("keeps working with the feature off again after 0016 ran", async () => {
			await reset();
			const db = await open();
			await runMigrations(db, provider, { config: config(true) });
			await expect(ensureSchema(db, config(false, true))).resolves.toBeUndefined();
		});

		it("gives parallel refreshes on separate pools one rotation and identical cookies", async () => {
			await reset();
			const world = await createWorld({ backend: backend() });
			const second = await world.start("second");
			const alice = await createUser(world, "alice");
			const signedIn = await passwordSignIn(world, alice);
			const remember = signedIn.cookies[REMEMBER_COOKIE];
			const replies = await Promise.all(
				Array.from({ length: 20 }, (_, i) =>
					call(world, "POST", "/auth/session/refresh", {
						cookies: { [REMEMBER_COOKIE]: remember },
						...(i % 2 === 1 && { instance: second }),
					}),
				),
			);
			expect(replies.map((r) => r.status)).toEqual(Array(20).fill(200));
			expect(new Set(replies.map((r) => JSON.stringify(r.raw))).size).toBe(1);
			expect((await world.db.select().from(sessionFamilies)).map((f) => f.generation)).toEqual([1]);
		});

		it.each(readdirSync(SCENARIOS).sort(compareCodeUnits))("conformance %s", async (file) => {
			await reset();
			const scenario = JSON.parse(readFileSync(join(SCENARIOS, file), "utf8")) as Scenario;
			await runScenario(scenario, backend());
		});
	});
}
