import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, symlinkSync } from "node:fs";
import { readdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { nextSteps } from "../src/index.js";
import { fillSecrets, scaffold } from "../src/scaffold.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = join(here, "..");
const repoPackages = join(pkgRoot, "..");
const TEMPLATES = ["hono-mcp", "next-saas", "cloudflare-workers"] as const;
const DASHES = new RegExp(`[${String.fromCharCode(0x2013, 0x2014)}]|&mdash;|&ndash;`);
const dirs: string[] = [];

function tempDir(): string {
	// Inside the package so module resolution can climb to the workspace node_modules.
	const dir = join(pkgRoot, `.tmp-template-${randomBytes(5).toString("hex")}`);
	dirs.push(dir);
	return dir;
}

afterEach(async () => {
	await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true })));
	dirs.length = 0;
});

async function allFiles(dir: string): Promise<string[]> {
	const out: string[] = [];
	for (const entry of await readdir(dir, { withFileTypes: true })) {
		const full = join(dir, entry.name);
		if (entry.isDirectory()) out.push(...(await allFiles(full)));
		else out.push(full);
	}
	return out;
}

async function scaffoldDemo(template: string): Promise<string> {
	const target = tempDir();
	await scaffold({
		targetDir: target,
		template,
		appName: "demo",
		dbDriver: "better-sqlite3",
		dbUrl: "./theauth.db",
	});
	return target;
}

type Manifest = {
	scripts: Record<string, string>;
	devDependencies: Record<string, string>;
};

async function manifestOf(target: string): Promise<Manifest> {
	return JSON.parse(await readFile(join(target, "package.json"), "utf-8")) as Manifest;
}

describe("starter regressions", () => {
	for (const template of TEMPLATES) {
		it(`${template}: every printed run step names a script in package.json`, async () => {
			const { scripts } = await manifestOf(await scaffoldDemo(template));
			for (const pm of ["npm", "pnpm", "yarn", "bun"] as const) {
				const run = pm === "npm" ? "npm run " : `${pm} `;
				const names = nextSteps("demo", pm, template)
					.filter((step) => step.startsWith(run) && step !== `${pm} install`)
					.map((step) => step.slice(run.length).split(" ")[0] ?? "");
				expect(names).toContain("dev");
				for (const name of names) expect(scripts, `${run}${name}`).toHaveProperty([name]);
			}
		});
	}

	it("next-saas has no schema push", async () => {
		const target = await scaffoldDemo("next-saas");
		const manifest = await manifestOf(target);
		expect(manifest.scripts).not.toHaveProperty(["db:push"]);
		expect(manifest.devDependencies).not.toHaveProperty(["drizzle-kit"]);
		expect(existsSync(join(target, "drizzle.config.ts"))).toBe(false);
	});

	it("next-saas ships sign-up, sign-in and sign-out on the library's routes", async () => {
		const target = await scaffoldDemo("next-saas");
		const read = (rel: string) => readFile(join(target, rel), "utf-8");
		for (const page of ["sign-in", "sign-up"]) {
			expect(await read(`src/app/${page}/page.tsx`)).toContain(`mode="${page}"`);
		}
		expect(await read("src/app/auth-form.tsx")).toContain("/api/auth/auth/email/");
		expect(await read("src/app/sign-out-button.tsx")).toContain("/api/auth/auth/sign-out");
		expect(await read("src/app/agents/create-agent-form.tsx")).toContain('"/api/auth/agents"');
		const sources = (await allFiles(join(target, "src"))).filter((f) => /\.tsx?$/.test(f));
		for (const file of sources) {
			const text = await readFile(file, "utf-8");
			// The session stays in the httpOnly cookie, and no page links to a missing route.
			expect(text, file).not.toMatch(/localStorage|sessionStorage|console\.|style=\{/);
			expect(text, file).not.toMatch(/href="\/api\//);
			expect(text, file).not.toContain("@glinr/theauth-react");
		}
	});

	it("next-saas keeps agent routes behind the default owner-scoped session check", async () => {
		const target = await scaffoldDemo("next-saas");
		const read = (rel: string) => readFile(join(target, rel), "utf-8");
		const route = await read("src/app/api/auth/[...theauth]/route.ts");
		expect(route).not.toMatch(/authenticate:|allowUnauthenticated|csrf:/);
		const agents = await read("src/app/agents/page.tsx");
		expect(agents).toContain('redirect("/sign-in")');
		expect(agents).toContain("agent.list({ userId: user.id })");
		const instance = await read("src/lib/theauth.ts");
		expect(instance).toContain("agents: { enabled: true }");
		expect(instance).toContain("beforeAgentCreate");
		expect(instance).toContain("requireVerification: !isDev");
	});

	it("next-saas lets users grant the permission its create form posts", async () => {
		const target = await scaffoldDemo("next-saas");
		const read = (rel: string) => readFile(join(target, rel), "utf-8");
		expect(await read("src/app/agents/create-agent-form.tsx")).toContain(
			"permissions: [AGENT_PERMISSION]",
		);
		expect(await read("src/app/api/auth/[...theauth]/route.ts")).toContain(
			"grantablePermissions: [AGENT_PERMISSION]",
		);
	});

	it("cloudflare-workers pins matching types, stubs unused drivers and skips boot migrations", async () => {
		const target = await scaffoldDemo("cloudflare-workers");
		const { devDependencies } = await manifestOf(target);
		// wrangler 4.177.0 peers on @cloudflare/workers-types ^5.
		expect(devDependencies["@cloudflare/workers-types"]).toMatch(/^\^5\./);
		expect(devDependencies.wrangler).toBe("^4.177.0");
		const wrangler = await readFile(join(target, "wrangler.toml"), "utf-8");
		for (const name of ["pg", "mysql2", "better-sqlite3", "@libsql/client"]) {
			expect(wrangler).toContain(`"${name}" = "./src/unused-db-driver.cjs"`);
		}
		expect(existsSync(join(target, "src/unused-db-driver.cjs"))).toBe(true);
		const worker = await readFile(join(target, "src/worker.ts"), "utf-8");
		expect(worker).toContain("skipMigrations: true");
	});

	it("cloudflare-workers writes one file per migration and keeps existing ones", async () => {
		const target = await scaffoldDemo("cloudflare-workers");
		const core = join(target, "node_modules", "@glinr", "theauth");
		mkdirSync(core, { recursive: true });
		await writeFile(join(core, "package.json"), '{"type":"module","exports":"./index.js"}');
		const sql =
			"/* Migration 0000: baseline */\n\nSELECT 1;\n\n/* Migration 0001: two-words */\n\nSELECT 2;\n";
		// The SQL is read at run time so no test data is spliced into generated code.
		await writeFile(join(core, "migration.sql"), sql);
		await writeFile(
			join(core, "index.js"),
			'import { readFileSync } from "node:fs";\nexport const migrationSql = () => readFileSync(new URL("./migration.sql", import.meta.url), "utf8");',
		);
		const run = () =>
			execFileSync(process.execPath, ["scripts/d1-migrations.mjs"], {
				cwd: target,
				encoding: "utf-8",
			});
		const baseline = join(target, "migrations", "0000_baseline.sql");

		run();
		const files = (await readdir(join(target, "migrations"))).sort();
		expect(files).toEqual(["0000_baseline.sql", "0001_two_words.sql"]);
		await writeFile(baseline, "edited");
		expect(run()).toBe("");
		expect(await readFile(baseline, "utf-8")).toBe("edited");
	});
});

describe("templates on real storage", () => {
	for (const template of TEMPLATES) {
		it(`${template}: no dashes, no memory database, no dev secret fallbacks, doctor script`, async () => {
			const target = tempDir();
			await scaffold({
				targetDir: target,
				template,
				appName: "demo",
				dbDriver: "better-sqlite3",
				dbUrl: "./theauth.db",
			});
			for (const file of await allFiles(target)) {
				const text = await readFile(file, "utf-8");
				const rel = file.replace(target, "");
				expect(text, `dash in ${rel}`).not.toMatch(DASHES);
				expect(text, `:memory: in ${rel}`).not.toContain(":memory:");
				expect(text, `dev secret in ${rel}`).not.toMatch(/dev-secret|dev-mcp-signing|change-me/);
				expect(text, `placeholder in ${rel}`).not.toMatch(/__(APP_NAME|DB_[A-Z_]+|WORKSPACE)__/);
			}
			const pkg = JSON.parse(await readFile(join(target, "package.json"), "utf-8")) as {
				scripts: Record<string, string>;
			};
			expect(pkg.scripts.doctor).toContain("doctor");
		});
	}

	it("writes .env with generated secrets and keeps an existing one", async () => {
		const target = tempDir();
		await scaffold({
			targetDir: target,
			template: "hono-mcp",
			appName: "demo",
			dbDriver: "better-sqlite3",
			dbUrl: "./theauth.db",
		});
		const env = await readFile(join(target, ".env"), "utf-8");
		for (const name of ["THEAUTH_SECRET", "ADMIN_API_KEY", "MCP_SIGNING_SECRET"]) {
			expect(env).toMatch(new RegExp(`^${name}=[0-9a-f]{64}$`, "m"));
		}
		expect(env).toContain("DATABASE_URL=./theauth.db");
		expect(await readFile(join(target, ".gitignore"), "utf-8")).toContain(".env");
	});

	it("fillSecrets only fills empty secret lines", () => {
		const out = fillSecrets("THEAUTH_SECRET=\nADMIN_API_KEY=keep-me\nPORT=1\n");
		expect(out).toMatch(/^THEAUTH_SECRET=[0-9a-f]{64}$/m);
		expect(out).toContain("ADMIN_API_KEY=keep-me");
	});

	it("hono-mcp seeds the owner with user.create and mounts the adapter wrapper", async () => {
		const target = tempDir();
		await scaffold({
			targetDir: target,
			template: "hono-mcp",
			appName: "demo",
			dbDriver: "better-sqlite3",
			dbUrl: "./theauth.db",
		});
		const server = await readFile(join(target, "src/server.ts"), "utf-8");
		expect(server).toContain("theauth.user.create");
		expect(server).toContain("theAuthHono(");
		expect(server).not.toContain("insert(users)");
		const instance = await readFile(join(target, "src/lib/theauth.ts"), "utf-8");
		expect(instance).toContain("sqlite-native");
	});

	it("hono-mcp typechecks against the workspace packages", async () => {
		const honoDir = join(repoPackages, "adapters", "hono");
		const nodeServer = join(pkgRoot, "..", "..", "node_modules", ".pnpm");
		const nodeServerDir = existsSync(nodeServer)
			? (await readdir(nodeServer)).find((n) => n.startsWith("@hono+node-server@"))
			: undefined;
		const coreDist = join(repoPackages, "core", "dist", "http", "index.d.ts");
		const honoDist = join(honoDir, "dist", "index.d.ts");
		const tsc = join(pkgRoot, "node_modules", ".bin", "tsc");
		if (!nodeServerDir || !existsSync(coreDist) || !existsSync(honoDist) || !existsSync(tsc)) {
			console.warn("typecheck skipped: workspace packages are not built");
			return;
		}
		const target = tempDir();
		await scaffold({
			targetDir: target,
			template: "hono-mcp",
			appName: "demo",
			dbDriver: "better-sqlite3",
			dbUrl: "./theauth.db",
		});
		const modules = join(target, "node_modules");
		mkdirSync(join(modules, "@glinr"), { recursive: true });
		mkdirSync(join(modules, "@hono"), { recursive: true });
		symlinkSync(join(repoPackages, "core"), join(modules, "@glinr", "theauth"));
		symlinkSync(honoDir, join(modules, "@glinr", "theauth-hono"));
		symlinkSync(join(honoDir, "node_modules", "hono"), join(modules, "hono"));
		symlinkSync(
			join(nodeServer, nodeServerDir, "node_modules", "@hono", "node-server"),
			join(modules, "@hono", "node-server"),
		);
		symlinkSync(join(pkgRoot, "node_modules", "@types"), join(modules, "@types"));
		expect(() =>
			execFileSync(tsc, ["--noEmit", "-p", join(target, "tsconfig.json")], { stdio: "pipe" }),
		).not.toThrow();
	}, 120_000);
});
