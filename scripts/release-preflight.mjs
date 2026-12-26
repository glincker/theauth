#!/usr/bin/env node
// Run by publish.yml before the first upload: every publishable package must build and pack, and each
// one about to be published must be accepted by npm trusted publishing. A half published release
// cannot be undone, so all problems are reported and nothing is uploaded if there is one.
// Run: node scripts/release-preflight.mjs [dir to be published ...]
import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { listPublishable } from "./publishable-packages.mjs";

const REGISTRY = "https://registry.npmjs.org";
const REPO = "glincker/theauth";

const run = (cmd, args, opts = {}) =>
	execFileSync(cmd, args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, ...opts });
const say = (line) => process.stdout.write(`${line}\n`);

/** Files the manifest promises to consumers. */
export function entryPoints(pkg) {
	const found = new Set();
	const visit = (value) => {
		if (typeof value === "string") {
			if (!value.includes("*")) found.add(value.replace(/^\.\//, ""));
		} else if (value && typeof value === "object") {
			for (const [key, next] of Object.entries(value)) {
				// Custom "source" conditions point at files that are not meant to ship.
				if (key !== "source" && key !== "development") visit(next);
			}
		}
	};
	for (const field of [pkg.main, pkg.module, pkg.types, pkg.bin, pkg.exports]) visit(field);
	return [...found];
}

export function checkPacked(pkg, files) {
	const problems = entryPoints(pkg)
		.filter((entry) => !files.has(entry))
		.map((entry) => `${entry} is declared but not in the tarball`);
	for (const field of ["dependencies", "peerDependencies", "optionalDependencies"]) {
		for (const [name, range] of Object.entries(pkg[field] ?? {})) {
			if (/^(workspace|file|link|catalog):/.test(range)) problems.push(`${name} is "${range}"`);
		}
	}
	const repo = typeof pkg.repository === "string" ? pkg.repository : (pkg.repository?.url ?? "");
	if (!repo.includes(REPO)) problems.push(`repository must point at ${REPO} for provenance`);
	return problems;
}

async function idToken() {
	const url = new URL(process.env.ACTIONS_ID_TOKEN_REQUEST_URL);
	url.searchParams.set("audience", "npm:registry.npmjs.org");
	const res = await fetch(url, {
		headers: { authorization: `Bearer ${process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
	});
	if (!res.ok) throw new Error(`no OIDC token: HTTP ${res.status}`);
	return (await res.json()).value;
}

// The same exchange npm makes before an upload. It fails when the trusted publisher is missing.
async function trusted(name) {
	const token = await idToken();
	const path = `/-/npm/v1/oidc/token/exchange/package/${name.replaceAll("/", "%2f")}`;
	const res = await fetch(new URL(path, REGISTRY), {
		method: "POST",
		headers: { authorization: `Bearer ${token}` },
	});
	return res.ok ? null : `npm refused trusted publishing (HTTP ${res.status})`;
}

async function main(publishing) {
	const dirs = listPublishable();
	const filters = dirs.map((dir) => `--filter=./${dir}...`);
	run("pnpm", ["exec", "turbo", "run", "build", ...filters], { stdio: "inherit" });

	const oidc = Boolean(process.env.ACTIONS_ID_TOKEN_REQUEST_URL);
	if (!oidc) say("No OIDC token here, trusted publishing is not checked.");
	const failures = [];
	const out = mkdtempSync(join(tmpdir(), "preflight-"));
	for (const dir of dirs) {
		const { name } = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
		const problems = [];
		try {
			const dest = mkdtempSync(join(out, "p-"));
			run("pnpm", ["pack", "--pack-destination", dest], { cwd: dir });
			const tarball = join(dest, readdirSync(dest)[0]);
			const files = new Set(
				run("tar", ["-tzf", tarball])
					.split("\n")
					.map((line) => line.replace(/^package\//, "")),
			);
			const packed = JSON.parse(run("tar", ["-xzOf", tarball, "package/package.json"]));
			problems.push(...checkPacked(packed, files));
		} catch (error) {
			problems.push(`does not pack: ${error.message.split("\n")[0]}`);
		}
		if (oidc) {
			const refused = await trusted(name);
			// Only a package in this run can break it, the rest are early warnings.
			if (refused && publishing.includes(dir)) problems.push(refused);
			else if (refused) say(`::warning::${name}: ${refused}`);
		}
		for (const problem of problems) failures.push(`${name}: ${problem}`);
	}
	rmSync(out, { recursive: true, force: true });

	for (const failure of failures) say(`::error::${failure}`);
	say(`Preflight: ${dirs.length} packages, ${failures.length} problems.`);
	process.exitCode = failures.length ? 1 : 0;
}

if (import.meta.url === `file://${process.argv[1]}`) await main(process.argv.slice(2));
