#!/usr/bin/env node
// Compares or copies the persistent sessions conformance suite shared with the Go repository.
// Usage: node scripts/sync-conformance.mjs --check <go dir> | --from <go dir>
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const LOCAL = join(ROOT, "packages/core/tests/conformance/persistent-sessions");
const TOP = ["README.md", "manifest.json"];
const SCENARIOS = "scenarios";

const byName = (a, b) => a.localeCompare(b);

function listSuite(dir) {
	const scenarios = existsSync(join(dir, SCENARIOS))
		? readdirSync(join(dir, SCENARIOS)).filter((name) => name.endsWith(".json"))
		: [];
	return [
		...TOP.filter((name) => existsSync(join(dir, name))),
		...scenarios.map((name) => `${SCENARIOS}/${name}`),
	].sort(byName);
}

function differences(source) {
	const files = [...new Set([...listSuite(source), ...listSuite(LOCAL)])].sort(byName);
	return files.filter((file) => {
		const theirs = join(source, file);
		const ours = join(LOCAL, file);
		if (!existsSync(theirs) || !existsSync(ours)) return true;
		return !readFileSync(theirs).equals(readFileSync(ours));
	});
}

function copy(source) {
	const files = listSuite(source);
	rmSync(join(LOCAL, SCENARIOS), { recursive: true, force: true });
	mkdirSync(join(LOCAL, SCENARIOS), { recursive: true });
	for (const file of files) cpSync(join(source, file), join(LOCAL, file));
	return files.length;
}

const [mode, dir] = process.argv.slice(2);
if ((mode !== "--check" && mode !== "--from") || !dir) {
	process.stderr.write("usage: sync-conformance.mjs --check <dir> | --from <dir>\n");
	process.exit(2);
}
const source = resolve(dir);
if (!existsSync(join(source, "manifest.json"))) {
	process.stderr.write(`no manifest.json in ${source}\n`);
	process.exit(2);
}
if (mode === "--from") {
	process.stdout.write(`copied ${copy(source)} files from ${source}\n`);
} else {
	const drift = differences(source);
	if (drift.length > 0) {
		process.stderr.write(`conformance suite drift:\n${drift.map((f) => `  ${f}`).join("\n")}\n`);
		process.exit(1);
	}
	process.stdout.write("conformance suite matches\n");
}
