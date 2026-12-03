import type { SqlExecutor } from "../../src/db/migrate/types.js";

/** Drops every theauth_ table. Foreign keys make order matter, so retry in passes. */
export async function dropAll(exec: SqlExecutor): Promise<void> {
	const list =
		exec.dialect === "postgres"
			? "SELECT table_name AS name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name LIKE 'theauth\\_%'"
			: "SELECT table_name AS name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name LIKE 'theauth\\_%'";
	for (let pass = 0; pass < 12; pass++) {
		const names = (await exec.all(list)).map((r) => String(r.name));
		if (names.length === 0) return;
		for (const name of names) {
			try {
				await exec.run(
					exec.dialect === "postgres"
						? `DROP TABLE IF EXISTS ${name} CASCADE`
						: `DROP TABLE IF EXISTS ${name}`,
				);
			} catch {
				// A table another one still references: the next pass gets it.
			}
		}
	}
	throw new Error("dialect suite: could not drop all theauth_ tables");
}
