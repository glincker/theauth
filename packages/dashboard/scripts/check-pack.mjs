// Fails the build when the tarball npm would publish lacks a file that package.json points at.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { stderr, stdout } from "node:process";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (file) => readFileSync(join(root, file), "utf8");
const pkg = JSON.parse(read("package.json"));

const targets = (entry) =>
	typeof entry === "string" ? [entry] : Object.values(entry ?? {}).flatMap(targets);

const [packed] = JSON.parse(
	execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], {
		cwd: root,
		encoding: "utf8",
	}),
);
const files = new Set(packed.files.map((file) => file.path));

// dist/app is not exported, but the CLI dashboard command serves it from the installed package.
const required = [pkg.main, pkg.types, ...targets(pkg.exports), "dist/app/index.html"];
const problems = [...new Set(required.map((file) => posix.normalize(file)))]
	.filter((file) => !files.has(file))
	.map((file) => `missing from the tarball: ${file}`);

if (problems.length === 0) {
	if (!read(pkg.main).startsWith('"use client";')) {
		problems.push(`${pkg.main} lost its "use client" directive`);
	}
	// Loading the entry in plain Node catches relative imports that only a bundler would resolve.
	const entry = await import(pkg.name);
	if (typeof entry.TheAuthDashboard !== "function") {
		problems.push("TheAuthDashboard is not exported");
	}
}

if (problems.length > 0) {
	stderr.write(`check-pack failed:\n${problems.join("\n")}\n`);
	process.exit(1);
}
stdout.write(`check-pack: ${files.size} files, every exported path is packed\n`);
