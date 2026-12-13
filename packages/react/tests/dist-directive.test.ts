import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const pkgRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = join(pkgRoot, `.tmp-dist-${process.pid}`);
const BUILD_TIMEOUT_MS = 120_000;

describe("built entry points", () => {
	beforeAll(() => {
		execFileSync(join(pkgRoot, "node_modules", ".bin", "tsup"), ["--out-dir", outDir, "--no-dts"], {
			cwd: pkgRoot,
			stdio: "pipe",
		});
	}, BUILD_TIMEOUT_MS);

	afterAll(async () => {
		await rm(outDir, { recursive: true, force: true });
	});

	// React Server Components call createContext on the server unless the entry says it is client code.
	it.each(["index.js", "query.js"])("keeps the use client directive first in %s", (entry) => {
		expect(readFileSync(join(outDir, entry), "utf-8").split("\n")[0]).toBe('"use client";');
	});
});
