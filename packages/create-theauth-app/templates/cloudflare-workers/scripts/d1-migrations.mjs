// Writes one D1 migration file per theAuth migration, from the installed @glinr/theauth version.
// Existing files are left alone, so after an upgrade only the new migrations are added.
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { migrationSql } from "@glinr/theauth";

mkdirSync("migrations", { recursive: true });
for (const block of migrationSql("sqlite").split(/^(?=\/\* Migration )/m)) {
	const header = /^\/\* Migration (\d+): (.+?) \*\//.exec(block);
	if (!header) continue;
	const file = `migrations/${header[1]}_${header[2].replace(/[^a-z0-9]+/gi, "_")}.sql`;
	if (existsSync(file)) continue;
	writeFileSync(file, `${block.trimEnd()}\n`);
	process.stdout.write(`wrote ${file}\n`);
}
