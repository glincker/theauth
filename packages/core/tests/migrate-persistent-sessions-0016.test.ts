import { describe, expect, it } from "vitest";
import { getSchemaStatus, runMigrations } from "../src/db/migrate/index.js";
import { ensureSchema } from "../src/db/migrations.js";
import type { TheAuthConfig } from "../src/types.js";
import { columnsOf, indexNames, ledgerIds, memoryDb } from "./helpers-schema-db.js";

const SECRET = "migration-secret-that-is-at-least-32-chars";

function config(persistent: boolean, skipMigrations = false): TheAuthConfig {
	return {
		database: { provider: "sqlite", url: ":memory:", skipMigrations },
		auth: {
			session: { secret: SECRET, ...(persistent && { persistent: { secret: SECRET } }) },
		},
	};
}

describe("migration 0016-persistent-sessions", () => {
	it("is neither applied nor required while persistent sessions are off", async () => {
		const { db, exec } = await memoryDb();
		await runMigrations(db, "sqlite", { config: config(false) });
		expect(await ledgerIds(exec)).not.toContain("0016");
		expect(await columnsOf(exec, "theauth_session_families")).toEqual([]);
		expect(await columnsOf(exec, "theauth_session_family_tokens")).toEqual([]);
		expect((await getSchemaStatus(db, "sqlite", config(false))).pending).toEqual([]);
		await expect(ensureSchema(db, config(false, true))).resolves.toBeUndefined();
	});

	it("is required and applied once the feature is on", async () => {
		const { db, exec } = await memoryDb();
		await runMigrations(db, "sqlite", { config: config(false) });
		const pending = (await getSchemaStatus(db, "sqlite", config(true))).pending.map((p) => p.id);
		expect(pending).toEqual(["0016"]);
		await expect(ensureSchema(db, config(true, true))).rejects.toThrow(/0016/);

		const result = await runMigrations(db, "sqlite", { config: config(true) });
		expect(result.applied).toEqual(["0016"]);
		expect(await columnsOf(exec, "theauth_session_families")).toEqual(
			expect.arrayContaining(["session_id", "rerotated_from", "security_stamp", "used_at"]),
		);
		expect(await columnsOf(exec, "theauth_session_family_tokens")).toEqual([
			"family_id",
			"verifier_hash",
			"generation",
			"created_at",
		]);
		expect(await indexNames(exec, "theauth_session_families")).toEqual(
			expect.arrayContaining(["theauth_session_families_session"]),
		);
	});
});
