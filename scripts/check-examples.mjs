// Typechecks every example and every create-theauth-app template. Run after the packages are built.
// Usage: node --experimental-strip-types scripts/check-examples.mjs [examples/<name> | templates/<name>]
// Scratch projects stay under the OS temp folder, whose path is printed at the end.
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { cp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { scaffold } from "../packages/create-theauth-app/src/scaffold.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const examples = join(root, "examples");
const tsc = join(root, "node_modules", ".bin", "tsc");
const nodeTypes = join(root, "packages", "core", "node_modules", "@types");
const only = process.argv.slice(2);
const TEMPLATES = ["hono-mcp", "next-saas", "cloudflare-workers"];
// Folders whose third party imports are not in the lockfile, installed into a scratch project.
const EXTERNAL = {
	"openai-agents-guard": ["@openai/agents", "zod"],
	"vercel-ai-sdk-guard": ["ai", "zod"],
};
const LOCAL = {
	"@glinr/theauth": "core",
	"@glinr/theauth-hono": "adapters/hono",
	"@glinr/theauth-nextjs": "adapters/nextjs",
};
const LOOSE_CONFIG = {
	target: "ES2023",
	lib: ["ES2023", "DOM"],
	module: "ESNext",
	moduleResolution: "bundler",
	strict: true,
	noEmit: true,
	skipLibCheck: true,
	allowImportingTsExtensions: true,
	types: ["node"],
};

const scratch = mkdtempSync(join(tmpdir(), "theauth-examples-"));
const tarballs = {};
const results = [];

function run(cmd, args, cwd) {
	const done = spawnSync(cmd, args, { cwd, encoding: "utf8" });
	if (done.status !== 0) {
		throw new Error(`${cmd} ${args.join(" ")}\n${done.stdout ?? ""}${done.stderr ?? ""}`);
	}
}

const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));

// The repo copy of a package, packed the way npm would serve it.
function pack(name) {
	if (!tarballs[name]) {
		const out = mkdtempSync(join(scratch, "pack-"));
		run("pnpm", ["pack", "--pack-destination", out], join(root, "packages", LOCAL[name]));
		tarballs[name] = `file:${join(out, readdirSync(out)[0])}`;
	}
	return tarballs[name];
}

function install(dir) {
	const file = join(dir, "package.json");
	const pkg = readJson(file);
	pkg.overrides = {};
	for (const field of ["dependencies", "devDependencies"]) {
		for (const name of Object.keys(pkg[field] ?? {})) {
			if (!LOCAL[name]) continue;
			pkg[field][name] = pack(name);
			pkg.overrides[name] = `$${name}`;
		}
	}
	writeFileSync(file, JSON.stringify(pkg, null, 2));
	run("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund"], dir);
}

function workspaceExample(dir) {
	const manifest = join(dir, "package.json");
	const pkg = existsSync(manifest) ? readJson(manifest) : {};
	const deps = { ...pkg.dependencies, ...pkg.devDependencies };
	const args = ["--noEmit", "-p", "tsconfig.json"];
	// An example without its own runtime types borrows Node types from core.
	if (!deps["@types/node"] && !deps["@cloudflare/workers-types"]) {
		args.push("--types", "node", "--typeRoots", nodeTypes);
	}
	if (deps.next) {
		// Next resolves CSS imports itself, and the tests import package sources outside the app.
		args.push("--allowImportingTsExtensions", "--noUncheckedSideEffectImports", "false");
		args.push("--rootDir", root);
	}
	run(tsc, args, dir);
}

// No package.json: compile in place against the built core package.
function looseExample(name, dir) {
	const config = join(mkdtempSync(join(scratch, `${name}-`)), "tsconfig.json");
	const core = join(root, "packages", "core", "dist", "index.d.ts");
	writeFileSync(
		config,
		JSON.stringify({
			compilerOptions: {
				...LOOSE_CONFIG,
				typeRoots: [nodeTypes],
				paths: { "@glinr/theauth": [core] },
			},
			include: [join(dir, "*.ts")],
		}),
	);
	run(tsc, ["-p", config], root);
}

async function externalExample(name, dir) {
	const target = join(scratch, name);
	await cp(dir, target, { recursive: true });
	const dependencies = { "@glinr/theauth": "*" };
	for (const dep of EXTERNAL[name]) dependencies[dep] = "*";
	writeFileSync(
		join(target, "package.json"),
		JSON.stringify({
			type: "module",
			dependencies,
			devDependencies: { "@types/node": "^22.0.0" },
		}),
	);
	writeFileSync(
		join(target, "tsconfig.json"),
		JSON.stringify({ compilerOptions: LOOSE_CONFIG, include: ["*.ts"] }),
	);
	install(target);
	run(tsc, ["-p", "tsconfig.json"], target);
}

function browserExample(dir) {
	readJson(join(dir, "manifest.json"));
	for (const file of readdirSync(dir).filter((f) => f.endsWith(".js"))) {
		run(process.execPath, ["--check", file], dir);
	}
}

async function template(name) {
	const target = join(scratch, `template-${name}`);
	await scaffold({
		targetDir: target,
		template: name,
		appName: "demo",
		dbDriver: "better-sqlite3",
		dbUrl: "./theauth.db",
	});
	install(target);
	run("npm", ["run", "typecheck"], target);
}

async function check(label, fn) {
	if (only.length > 0 && !only.includes(label)) return;
	try {
		await fn();
		results.push(true);
		process.stdout.write(`PASS ${label}\n`);
	} catch (error) {
		results.push(false);
		process.stdout.write(`FAIL ${label}\n${error.message}\n`);
	}
}

for (const entry of readdirSync(examples, { withFileTypes: true })) {
	if (!entry.isDirectory()) continue;
	const { name } = entry;
	const dir = join(examples, name);
	await check(`examples/${name}`, () => {
		if (existsSync(join(dir, "tsconfig.json"))) return workspaceExample(dir);
		if (EXTERNAL[name]) return externalExample(name, dir);
		if (existsSync(join(dir, "manifest.json"))) return browserExample(dir);
		if (readdirSync(dir).some((f) => f.endsWith(".ts"))) return looseExample(name, dir);
		throw new Error("no check covers this folder, add one");
	});
}
for (const name of TEMPLATES) await check(`templates/${name}`, () => template(name));

const failed = results.filter((ok) => !ok).length;
process.stdout.write(`${results.length - failed} passed, ${failed} failed (scratch: ${scratch})\n`);
process.exit(failed > 0 || results.length === 0 ? 1 : 0);
