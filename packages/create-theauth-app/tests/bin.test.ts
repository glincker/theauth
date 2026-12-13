import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const pkgRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
// A direct child of the package, so the built files resolve node_modules and ../templates as dist does.
const outDir = join(pkgRoot, `.tmp-bin-${randomBytes(5).toString("hex")}`);
const BUILD_TIMEOUT_MS = 120_000;

function run(entry: string) {
	return spawnSync(process.execPath, [join(outDir, entry)], {
		cwd: pkgRoot,
		input: "",
		encoding: "utf-8",
		timeout: BUILD_TIMEOUT_MS,
	});
}

describe("built package", () => {
	beforeAll(() => {
		execFileSync(join(pkgRoot, "node_modules", ".bin", "tsup"), ["--out-dir", outDir], {
			cwd: pkgRoot,
			stdio: "pipe",
		});
	}, BUILD_TIMEOUT_MS);

	afterAll(async () => {
		await rm(outDir, { recursive: true, force: true });
	});

	it("starts the bin and shows the first prompt", () => {
		const result = run("bin.js");

		expect(result.stderr).not.toContain("SyntaxError");
		expect(result.status).toBe(0);
		expect(result.stdout).toContain("Project directory");
	});

	it("loads the library entry", () => {
		const result = run("index.js");

		expect(result.stderr).toBe("");
		expect(result.status).toBe(0);
	});

	it.each(["bin.js", "index.js"])("emits one shebang, on the first line of %s", (entry) => {
		const lines = readFileSync(join(outDir, entry), "utf-8").split("\n");

		expect(lines.flatMap((line, i) => (line.startsWith("#!") ? [i] : []))).toEqual([0]);
	});
});
