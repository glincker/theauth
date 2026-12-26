/** A signed-in user limited to their own resources cannot choose their agents' permissions freely. */
import { describe, expect, it } from "vitest";
import type { TheAuthHandlerOptions } from "../../src/http/index.js";
import { createTheAuthHandler } from "../../src/http/index.js";
import type { Permission } from "../../src/types.js";
import { BASE, makeAuth, newAgent, seedUser, sessionToken } from "./helpers.js";

const READ_DOCS: Permission = { resource: "docs", actions: ["read"] };

async function setup(options: TheAuthHandlerOptions = {}) {
	const auth = await makeAuth();
	const token = await sessionToken(auth, "u1");
	const handler = createTheAuthHandler(auth, { rateLimit: false, ...options });
	const call = (method: string, path: string, body: unknown) =>
		handler(
			new Request(`${BASE}${path}`, {
				method,
				headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
				body: JSON.stringify(body),
			}),
		);
	const create = (permissions: Permission[]) =>
		call("POST", "/agents", { ownerId: "u1", name: "x", type: "autonomous", permissions });
	return { auth, call, create };
}

describe("permission grants by a signed-in user", () => {
	it("are refused by default on create and on widening updates", async () => {
		const { auth, call, create } = await setup();
		expect((await create([{ resource: "*", actions: ["*"] }])).status).toBe(403);
		const agent = await newAgent(auth, "u1");
		const widen = await call("PATCH", `/agents/${agent.id}`, {
			permissions: [{ resource: "billing", actions: ["read"] }],
		});
		expect(widen.status).toBe(403);
		expect((await auth.agent.get(agent.id))?.permissions[0]?.resource).toBe("docs");
	});

	it("keep renames, unchanged sets and narrowing working", async () => {
		const { auth, call } = await setup();
		const agent = await newAgent(auth, "u1");
		const path = `/agents/${agent.id}`;
		expect((await call("PATCH", path, { name: "new" })).status).toBe(200);
		expect((await call("PATCH", path, { permissions: [READ_DOCS] })).status).toBe(200);
		expect((await call("PATCH", path, { permissions: [] })).status).toBe(200);
	});

	it("cannot drop a constraint an administrator set", async () => {
		const { auth, call } = await setup();
		await seedUser(auth, "u1");
		const guarded = { resource: "docs:secret", actions: ["read"] };
		const agent = await auth.agent.create({
			ownerId: "u1",
			name: "a",
			type: "autonomous",
			permissions: [
				{ ...guarded, constraints: { requireApproval: true } },
				{ resource: "docs:*", actions: ["read"] },
			],
		});
		const patch = (permissions: Permission[]) =>
			call("PATCH", `/agents/${agent.id}`, { permissions });
		expect((await patch([guarded])).status).toBe(403);
		expect((await patch([{ resource: "docs:*", actions: ["read"] }])).status).toBe(403);
		expect((await patch([{ ...guarded, constraints: { requireApproval: true } }])).status).toBe(
			200,
		);
	});

	it("cannot move an unrestricted rule ahead of a constrained one", async () => {
		const { auth, call } = await setup();
		await seedUser(auth, "u1");
		const wide = { resource: "docs:*", actions: ["read"] };
		const guarded = {
			resource: "docs:secret",
			actions: ["read"],
			constraints: { requireApproval: true },
		};
		const agent = await auth.agent.create({
			ownerId: "u1",
			name: "a",
			type: "autonomous",
			permissions: [guarded, wide],
		});
		const patch = async (permissions: Permission[]) =>
			(await call("PATCH", `/agents/${agent.id}`, { permissions })).status;
		expect(await patch([wide, guarded])).toBe(403);
		expect(await patch([guarded, wide])).toBe(200);
	});

	it("follow grantablePermissions: a list, a function or any", async () => {
		const list = await setup({ grantablePermissions: [{ resource: "docs:*", actions: ["read"] }] });
		expect((await list.create([{ resource: "docs:a", actions: ["read"] }])).status).toBe(201);
		expect((await list.create([{ resource: "docs:a", actions: ["write"] }])).status).toBe(403);
		const fn = await setup({
			grantablePermissions: async ({ id }) => (id === "u1" ? [READ_DOCS] : []),
		});
		expect((await fn.create([READ_DOCS])).status).toBe(201);
		const throwing = await setup({
			grantablePermissions: () => {
				throw new Error("down");
			},
		});
		expect((await throwing.create([READ_DOCS])).status).toBe(403);
		const any = await setup({ grantablePermissions: "any" });
		expect((await any.create([{ resource: "*", actions: ["*"] }])).status).toBe(201);
	});

	it("do not limit a caller vouched for by authenticate", async () => {
		const { create } = await setup({ authenticate: async () => ({ id: "admin" }) });
		expect((await create([{ resource: "*", actions: ["*"] }])).status).toBe(201);
	});

	it("apply to devices and enrollment tokens", async () => {
		const { call } = await setup();
		const permissions = [{ resource: "*", actions: ["*"] }];
		const device = { ownerId: "u1", name: "d", permissions };
		expect((await call("POST", "/devices", device)).status).toBe(403);
		const plain = await call("POST", "/devices", { ownerId: "u1", name: "d" });
		expect(plain.status).toBe(201);
		const { data } = (await plain.json()) as { data: { id?: string; device?: { id: string } } };
		const id = data.id ?? data.device?.id;
		expect((await call("PATCH", `/devices/${id}`, { permissions })).status).toBe(403);
		const claim = { ownerId: "u1", kind: "claim", permissions };
		expect((await call("POST", "/devices/enrollment-tokens", claim)).status).toBe(403);
	});
});
