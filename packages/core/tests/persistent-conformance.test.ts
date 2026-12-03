/** The shared persistent session conformance suite, also run by the Go implementation. */

import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { compareCodeUnits } from "../src/compare.js";
import type { Scenario } from "./persistent/harness.js";
import { runScenario } from "./persistent/harness.js";

const DIR = join(__dirname, "conformance", "persistent-sessions");
/** Pins the manifest. The Go repository pins the same value: change both together. */
const SUITE_DIGEST = "53b627a8c3ad6727aabbce42283bd7f2b036855f65b4ddb36c38f2b47d6273b8";

const files = readdirSync(join(DIR, "scenarios")).sort(compareCodeUnits);
const read = (file: string) => readFileSync(join(DIR, "scenarios", file));
const sha256 = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex");

describe("persistent session conformance manifest", () => {
	const manifest = JSON.parse(readFileSync(join(DIR, "manifest.json"), "utf8")) as {
		scenarios: Record<string, string>;
		suiteDigest: string;
	};

	it("lists exactly the scenario files with their SHA-256", () => {
		const sums = Object.fromEntries(files.map((file) => [file, sha256(read(file))]));
		expect(manifest.scenarios).toEqual(sums);
	});

	it("matches the pinned suite digest", () => {
		const lines = Object.entries(manifest.scenarios)
			.sort(([a], [b]) => compareCodeUnits(a, b))
			.map(([file, sum]) => `${file} ${sum}\n`)
			.join("");
		expect(sha256(lines)).toBe(SUITE_DIGEST);
		expect(manifest.suiteDigest).toBe(SUITE_DIGEST);
	});
});

describe("persistent session conformance", () => {
	it.each(files)("%s", { timeout: 60_000 }, async (file) => {
		const scenario = JSON.parse(read(file).toString("utf8")) as Scenario;
		const skips = await runScenario(scenario);
		const declared: Record<string, string[]> = {
			"11-revocation-paths.json": ["path:account_recovery"],
			// Signed in twice, with and without remember.
			"13-signin-methods.json": ["method:login_approval", "method:login_approval"],
		};
		expect(skips).toEqual(declared[file] ?? []);
	});
});
