/** Policies hold for every spelling of a path, for listed permissions, and for key-bound agent tokens. */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as schema from "../../core/src/db/schema.js";
import { createTheAuth } from "../../core/src/theauth.js";
import { createGateway } from "../src/gateway.js";
import { matchPolicies } from "../src/policy-matcher.js";
import type { GatewayConfig, GatewayPolicy } from "../src/types.js";

const JKT_EXTRACTOR = { "x5t#S256": (req: Request) => req.headers.get("x-test-cert") };
const THUMBPRINT = "A".repeat(43);

const b64 = (data: string | ArrayBuffer) => Buffer.from(data as string).toString("base64url");
const sha = async (text: string) =>
	b64(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));

/** An ES256 DPoP key: its RFC 7638 thumbprint and a proof builder. */
async function dpopKey() {
	const alg = { name: "ECDSA", namedCurve: "P-256" };
	const pair = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]);
	const { crv, kty, x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
	const jwk = { crv, kty, x, y };
	const prove = async (token: string, htu: string) => {
		const claims = {
			htm: "GET",
			htu,
			jti: crypto.randomUUID(),
			iat: Math.floor(Date.now() / 1000),
			ath: await sha(token),
		};
		const header = { alg: "ES256", typ: "dpop+jwt", jwk };
		const input = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(claims))}`;
		const signature = await crypto.subtle.sign(
			{ name: "ECDSA", hash: "SHA-256" },
			pair.privateKey,
			new TextEncoder().encode(input),
		);
		return `${input}.${b64(signature)}`;
	};
	return { jkt: await sha(JSON.stringify(jwk)), prove };
}

async function world(confirmation?: Record<string, unknown>) {
	const theauth = await createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		agents: { enabled: true, ...(confirmation ? { confirmation } : {}) },
	});
	const now = new Date();
	await theauth.db
		.insert(schema.users)
		.values({ id: "u", email: "u@example.com", name: "u", createdAt: now, updatedAt: now });
	const agent = (extra: { cnf?: Record<string, string>; resource?: string } = {}) =>
		theauth.agent.create({
			ownerId: "u",
			name: "a",
			type: "autonomous",
			permissions: [{ resource: extra.resource ?? "api", actions: ["read"] }],
			...(extra.cnf ? { cnf: extra.cnf } : {}),
		});
	const gate = (policies: GatewayPolicy[], extra: Partial<GatewayConfig> = {}) => {
		const g = createGateway({ upstream: "http://upstream.test", theauth, policies, ...extra });
		return async (path: string, headers: Record<string, string> = {}) =>
			g.handleRequest(new Request(`http://gateway.test${path}`, { headers }));
	};
	return { agent, gate };
}

let upstream: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
	upstream = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("ok"));
});
afterEach(() => upstream.mockRestore());

const ADMIN: GatewayPolicy = {
	path: "/admin/**",
	requiredPermissions: [{ resource: "admin", actions: ["read"] }],
};

describe("path spelling", () => {
	const spellings = [
		"/admin/users",
		"/ADMIN/users",
		"/%61dmin/users",
		"/%2561dmin/users",
		"//admin/users",
		"/x/..%2fadmin/users",
		"/x%2f..%2fadmin/users",
		"/x%5c..%5cadmin/users",
		"/admin;v=1/users",
		"/%61dmin/users%0a",
		"/%61dmin/%ff",
	];
	it.each(spellings)("applies the policy to %s", async (path) => {
		const { agent, gate } = await world();
		const call = gate([ADMIN], { allowEncodedSlashes: true });
		const auth = { Authorization: `Bearer ${(await agent()).token}` };
		expect((await call(path, auth)).status).toBe(403);
		expect(upstream).not.toHaveBeenCalled();
		const admin = { Authorization: `Bearer ${(await agent({ resource: "admin" })).token}` };
		expect((await call(path, admin)).status).toBe(200);
	});

	it("treats a trailing slash like the bare path", async () => {
		const { agent, gate } = await world();
		const call = gate([{ ...ADMIN, path: "/admin" }]);
		const auth = { Authorization: `Bearer ${(await agent()).token}` };
		expect((await call("/admin/", auth)).status).toBe(403);
	});

	it("keeps a public path public only when every reading of it is public", async () => {
		const { gate } = await world();
		const call = gate([{ path: "/public/*", public: true }, ADMIN], { allowEncodedSlashes: true });
		expect((await call("/public/logo.png")).status).toBe(200);
		expect((await call("/public/a%20b.png")).status).toBe(200);
		expect((await call("/public/..%2fadmin%2fusers")).status).toBe(401);
		expect((await call("/PUBLIC/logo.png")).status).toBe(401);
	});

	it("forwards the path as the client sent it", async () => {
		const { gate } = await world();
		const call = gate([{ path: "/public/**", public: true }], { allowEncodedSlashes: true });
		await call("/public/@scope%2fname");
		const sent = upstream.mock.calls[0]?.[0] as Request;
		expect(new URL(sent.url).pathname).toBe("/public/@scope%2fname");
	});

	it("caseSensitivePaths turns off case folding only", async () => {
		const { agent, gate } = await world();
		const call = gate([ADMIN], { caseSensitivePaths: true });
		const auth = { Authorization: `Bearer ${(await agent()).token}` };
		expect((await call("/ADMIN/users", auth)).status).toBe(200);
		expect((await call("/%61dmin/users", auth)).status).toBe(403);
	});
});

describe("permissions with authentication turned off", () => {
	it.each([{ requireAuth: false }, { public: true }])("still enforces them with %o", async (o) => {
		const { agent, gate } = await world();
		const call = gate([{ ...ADMIN, ...o }]);
		expect((await call("/admin/x")).status).toBe(401);
		const token = (await agent({ resource: "admin" })).token;
		expect((await call("/admin/x", { Authorization: `Bearer ${token}` })).status).toBe(200);
	});
});

describe("key-bound agent tokens", () => {
	it("needs the proof even on a policy without permissions", async () => {
		const { agent, gate } = await world({ methods: JKT_EXTRACTOR });
		const { token } = await agent({ cnf: { "x5t#S256": THUMBPRINT } });
		const call = gate([]);
		const Authorization = `Bearer ${token}`;
		expect((await call("/x", { Authorization })).status).toBe(401);
		expect((await call("/x", { Authorization, "x-test-cert": "B".repeat(43) })).status).toBe(401);
		expect((await call("/x", { Authorization, "x-test-cert": THUMBPRINT })).status).toBe(200);
	});

	it("accepts a DPoP proof and passes it on to the permission check", async () => {
		const { agent, gate } = await world({ dpop: {} });
		const key = await dpopKey();
		const { token } = await agent({ cnf: { jkt: key.jkt } });
		const call = gate([
			{ path: "/api", requiredPermissions: [{ resource: "api", actions: ["read"] }] },
		]);
		const bare = await call("/api", { Authorization: `Bearer ${token}` });
		expect(bare.status).toBe(401);
		expect(bare.headers.get("www-authenticate")).toMatch(/^DPoP /);
		const proof = await key.prove(token, "http://gateway.test/api");
		const ok = await call("/api", { Authorization: `DPoP ${token}`, DPoP: proof });
		expect(ok.status).toBe(200);
	});

	it("honours agents.confirmation.required", async () => {
		const { agent, gate } = await world({ methods: JKT_EXTRACTOR, required: true });
		const { token } = await agent();
		expect((await gate([])("/x", { Authorization: `Bearer ${token}` })).status).toBe(401);
	});
});

describe("paths upstreams may read differently", () => {
	const closed = (path: string, method?: string): GatewayPolicy => ({
		path,
		...(method ? { method } : {}),
		requiredPermissions: [{ resource: "admin", actions: ["read"] }],
	});
	const open = (path: string): GatewayPolicy => ({ path, public: true });
	const cases: Array<[GatewayPolicy[], string]> = [
		[[closed("/users/*/admin"), open("/users/**")], "/users/a%2fb/%61dmin"],
		[[closed("/café/**"), open("/**")], "/caf%C3%A9/%ff"],
		[[closed("/café/**"), open("/**")], "/c%61f%C3%A9/x"],
		[[closed("/caf%C3%A9/**"), open("/**")], "/c%61f%C3%A9/x"],
		[[closed("/a/admin/**"), open("/**")], "/a//..%2fadmin/x"],
		[[closed("/admin/"), open("/**")], "/admin"],
	];

	it.each(cases)("%j does not serve %s openly", async (policies, path) => {
		const { gate } = await world();
		for (const allowEncodedSlashes of [false, true]) {
			const response = await gate(policies, { allowEncodedSlashes })(path);
			const refused = !allowEncodedSlashes && /%2f/i.test(path);
			expect(response.status).toBe(refused ? 400 : 401);
		}
		expect(upstream).not.toHaveBeenCalled();
	});

	it("refuses an encoded slash or backslash unless allowed, at any depth of encoding", async () => {
		const { gate } = await world();
		for (const path of ["/p/a%2Fb", "/p/a%5cb", "/p/a%252fb"]) {
			expect((await gate([open("/**")])(path)).status).toBe(400);
			expect((await gate([open("/**")], { allowEncodedSlashes: true })(path)).status).toBe(200);
		}
	});

	it("matches HEAD against a GET policy", () => {
		const policies = [closed("/x", "GET"), open("/**")];
		expect(matchPolicies(policies, "/x", "HEAD")).toEqual([policies[0]]);
	});
});

describe("method and path readings", () => {
	const open = (path: string, method?: string): GatewayPolicy => ({
		path,
		public: true,
		...(method ? { method } : {}),
	});
	const closed = (path: string, method?: string): GatewayPolicy => ({
		path,
		requiredPermissions: [{ resource: "admin", actions: ["read"] }],
		...(method ? { method } : {}),
	});

	it("enforces the stricter of the HEAD and GET policies on HEAD", () => {
		const policies = [open("/x", "HEAD"), closed("/x", "GET"), open("/y", "GET"), closed("/y")];
		expect(matchPolicies(policies, "/x", "HEAD")).toEqual([policies[1]]);
		const head = closed("/y", "HEAD");
		expect(matchPolicies([open("/y", "GET"), head], "/y", "HEAD")).toEqual([head]);
		expect(matchPolicies([open("/y", "GET")], "/y", "HEAD")).toHaveLength(1);
		expect(matchPolicies([open("/z", "HEAD"), open("/**", "POST")], "/z", "HEAD")).toEqual([]);
	});

	it("merges slashes while keeping path parameters", () => {
		const policies = [closed("/admin/*"), open("/**")];
		for (const path of ["//admin/;v", "/admin//;v", "//admin//;v"]) {
			expect(matchPolicies(policies, path, "GET")).toEqual([policies[0]]);
		}
	});
});
