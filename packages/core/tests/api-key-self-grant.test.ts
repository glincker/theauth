import { describe, expect, it } from "vitest";
import { createApiKeyManagerModule } from "../src/auth/api-key-manager.js";
import { apiKeys as apiKeysPlugin } from "../src/auth/api-key-plugin.js";
import type { ApiKeyScopeConfig } from "../src/auth/api-key-scope.js";
import { createRequestUserResolver } from "../src/auth/request-user.js";
import { apiKeys, users } from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";

type Post = (body: Record<string, unknown>) => Promise<Response | null>;

async function headless(config: ApiKeyScopeConfig) {
	const fx = await sessionFixture(["user"]);
	const keys = createApiKeyManagerModule(config, fx.db, {
		resolveUser: createRequestUserResolver(fx.db, fx.sessions, null),
	});
	const call = fx.caller(keys.handleRequest);
	const token = await fx.tokenFor("user");
	const post: Post = (body) =>
		call("POST", "/auth/api-keys", { userId: "user", name: "k", ...body }, token);
	return { db: fx.db, keys, post };
}

async function plugin(config: ApiKeyScopeConfig) {
	const theauth = await createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		auth: { session: { secret: TEST_SESSION_SECRET } },
		apiKeys: {},
		plugins: [apiKeysPlugin(config)],
	});
	const now = new Date();
	await theauth.db
		.insert(users)
		.values({ id: "user", email: "user@example.com", createdAt: now, updatedAt: now });
	const token = (await theauth.auth.session?.create("user"))?.token;
	const post: Post = (body) =>
		theauth.plugins.handleRequest(
			new Request("http://localhost/auth/api-keys", {
				method: "POST",
				headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
				body: JSON.stringify({ name: "k", ...body }),
			}),
		);
	const keys = createApiKeyManagerModule({}, theauth.db);
	return { db: theauth.db, keys, post };
}

describe.each([
	["headless handler", headless],
	["apiKeys plugin", plugin],
])("self service API key permissions over the %s", (_name, build) => {
	it.each([
		["*"],
		["admin:*"],
		["agents:read"],
	])("refuses %s when the caller's grants are unknown", async (permission) => {
		const { db, post } = await build({});
		const res = await post({ permissions: [permission] });
		expect(res?.status).toBe(403);
		expect(await res?.json()).toMatchObject({
			error: "permissions_not_grantable",
			denied: [permission],
		});
		expect(await db.select().from(apiKeys)).toHaveLength(0);
	});

	it("still creates a key without permissions", async () => {
		const { post } = await build({});
		expect((await post({ permissions: [] }))?.status).toBe(201);
	});

	it("allows only what the caller's grants cover", async () => {
		const { db, post } = await build({ grantablePermissions: () => ["agents:read", "files:*"] });
		expect((await post({ permissions: ["agents:read", "files:write"] }))?.status).toBe(201);
		for (const permission of ["*", "agents:write", "agents:*", "files"]) {
			expect((await post({ permissions: [permission] }))?.status, permission).toBe(403);
		}
		expect(await db.select().from(apiKeys)).toHaveLength(1);
	});

	it("lets a named admin override the cap", async () => {
		const { post } = await build({ adminOverride: (userId) => userId === "user" });
		expect((await post({ permissions: ["*"] }))?.status).toBe(201);
	});

	it("rejects permission entries that are not non-empty strings", async () => {
		const { db, post } = await build({ grantablePermissions: () => ["*"] });
		for (const permissions of [[1], [""], [{ a: 1 }], [null], "*"]) {
			expect((await post({ permissions }))?.status).toBe(400);
		}
		expect(await db.select().from(apiKeys)).toHaveLength(0);
	});

	it("does not cap server code calling create", async () => {
		const { keys } = await build({});
		const made = await keys.create({ userId: "user", name: "server", permissions: ["*"] });
		expect(made.apiKey.permissions).toEqual(["*"]);
	});
});

describe("organization roles do not make API key grants", () => {
	it("refuses a wildcard key to a user who owns an organization they created", async () => {
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			auth: { session: { secret: TEST_SESSION_SECRET } },
			org: {},
			apiKeys: {},
		});
		const now = new Date();
		await theauth.db
			.insert(users)
			.values({ id: "user", email: "user@example.com", createdAt: now, updatedAt: now });
		const token = (await theauth.auth.session?.create("user"))?.token;
		const post = (path: string, body: unknown) =>
			new Request(`http://localhost${path}`, {
				method: "POST",
				headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
				body: JSON.stringify(body),
			});
		const org = await theauth.org?.handleRequest(post("/auth/org", { name: "Mine", slug: "mine" }));
		expect(org?.status).toBe(201);
		const res = await theauth.apiKeys?.handleRequest(
			post("/auth/api-keys", { userId: "user", name: "k", permissions: ["*"] }),
		);
		expect(res?.status).toBe(403);
		expect(await theauth.db.select().from(apiKeys)).toHaveLength(0);
	});
});
