import { eq } from "drizzle-orm";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createAdminModule } from "../src/auth/admin.js";
import { gdpr } from "../src/auth/gdpr-plugin.js";
import { createOrgModule } from "../src/auth/organization.js";
import type { ScimModule } from "../src/auth/scim.js";
import { createScimModule } from "../src/auth/scim.js";
import type { Database } from "../src/db/database.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { agents, auditLogs, organizations, orgMembers, sessions, users } from "../src/db/schema.js";
import type { PluginContext, PluginEndpoint } from "../src/plugin/types.js";

const BEARER = "scim-test-token";
const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const CORE = "urn:ietf:params:scim:schemas:core:2.0:User";

let db: Database;
let mod: ScimModule;

beforeEach(async () => {
	db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	mod = createScimModule({ bearerToken: BEARER }, db);
});

async function scim(method: string, path: string, body?: unknown) {
	const res = await mod.handleRequest(
		new Request(`https://api.example.com/scim/v2${path}`, {
			method,
			headers: {
				"Content-Type": "application/scim+json",
				Authorization: `Bearer ${BEARER}`,
			},
			body: body === undefined ? undefined : JSON.stringify(body),
		}),
	);
	const text = await res?.text();
	return { status: res?.status, json: (text ? JSON.parse(text) : {}) as Record<string, unknown> };
}

const patch = (path: string, ...Operations: unknown[]) =>
	scim("PATCH", path, { schemas: [PATCH], Operations });

async function seed(id: string, extra: Partial<typeof users.$inferInsert> = {}) {
	const now = new Date();
	await db
		.insert(users)
		.values({ id, email: `${id}@example.com`, createdAt: now, updatedAt: now, ...extra });
}

async function userRow(id: string) {
	return (await db.select().from(users).where(eq(users.id, id)))[0];
}

async function memberIds(orgId: string) {
	const rows = await db.select().from(orgMembers).where(eq(orgMembers.orgId, orgId));
	return rows.map((r) => r.userId).sort();
}

async function gdprDelete(userId: string, body: object, options?: Parameters<typeof gdpr>[0]) {
	const endpoints: PluginEndpoint[] = [];
	await gdpr(options).init?.({
		db,
		addEndpoint: (e: PluginEndpoint) => endpoints.push(e),
		addMigration: () => undefined,
	} as unknown as PluginContext);
	const endpoint = endpoints.find((e) => e.path === "/auth/gdpr/delete");
	const res = await endpoint?.handler(
		new Request("http://x.test/auth/gdpr/delete", {
			method: "DELETE",
			body: JSON.stringify({ confirm: "delete my account", ...body }),
		}),
		{ getUser: async () => ({ id: userId }) } as unknown as Parameters<
			PluginEndpoint["handler"]
		>[1],
	);
	expect(res?.status).toBe(200);
}

async function orgIds() {
	return (await db.select().from(organizations)).map((o) => o.id);
}

describe("erasure and organizations", () => {
	it("does not delete an organization the user no longer owns", async () => {
		for (const id of ["a", "b"]) await seed(id);
		const org = createOrgModule({}, db);
		const { id } = await org.create({ name: "Acme", slug: "acme", ownerId: "a" });
		await org.addMember(id, "b", "owner");
		await org.removeMember(id, "a");
		expect((await org.get(id))?.ownerId).toBe("b");

		await gdprDelete("a", { deleteOrganizations: true });
		expect(await orgIds()).toEqual([id]);
	});

	it("reassigns ownerId on demotion", async () => {
		for (const id of ["a", "b"]) await seed(id);
		const org = createOrgModule({}, db);
		const { id } = await org.create({ name: "Acme", slug: "acme", ownerId: "a" });
		await org.addMember(id, "b", "owner");
		await org.updateMemberRole(id, "a", "member");
		expect((await org.get(id))?.ownerId).toBe("b");
	});

	it("keeps a shared organization and deletes a solely owned one", async () => {
		for (const id of ["a", "b"]) await seed(id);
		const org = createOrgModule({}, db);
		const shared = await org.create({ name: "Shared", slug: "shared", ownerId: "a" });
		await org.addMember(shared.id, "b", "owner");
		await org.create({ name: "Solo", slug: "solo", ownerId: "a" });

		await gdprDelete("a", { deleteOrganizations: true });
		expect(await orgIds()).toEqual([shared.id]);
		expect((await org.get(shared.id))?.ownerId).toBe("b");
		expect(await memberIds(shared.id)).toEqual(["b"]);
	});

	it("never makes a member the owner of a SCIM group", async () => {
		for (const id of ["a", "b"]) await seed(id);
		const created = await scim("POST", "/Groups", {
			displayName: "Eng",
			members: [{ value: "a" }, { value: "b" }],
		});
		expect(created.status).toBe(201);
		const [org] = await db.select().from(organizations);
		expect(["a", "b"]).not.toContain(org?.ownerId);

		await gdprDelete("a", { deleteOrganizations: true });
		expect(await memberIds(created.json.id as string)).toEqual(["b"]);
	});
});

describe("erasure and audit rows", () => {
	async function seedAudit() {
		await seed("u");
		await seed("owner");
		const now = new Date();
		await db.insert(agents).values({
			id: "ag",
			ownerId: "owner",
			name: "a",
			type: "autonomous",
			status: "active",
			tokenHash: "h",
			tokenPrefix: "p",
			createdAt: now,
			updatedAt: now,
		});
		await db.insert(auditLogs).values({
			id: "row",
			agentId: "ag",
			userId: "u",
			action: "read",
			resource: "r",
			result: "allowed",
			durationMs: 1,
			timestamp: now,
		});
	}
	const hasRow = async () =>
		(await db.select().from(auditLogs).where(eq(auditLogs.id, "row"))).length === 1;

	it("ignores keepAuditLogs from the request", async () => {
		await seedAudit();
		await gdprDelete("u", { keepAuditLogs: false });
		expect(await hasRow()).toBe(true);
	});

	it("deletes audit rows when the server option says so", async () => {
		await seedAudit();
		await gdprDelete("u", {}, { keepAuditLogs: false });
		expect(await hasRow()).toBe(false);
	});
});

describe("SCIM email case", () => {
	const create = (email: string) =>
		scim("POST", "/Users", { userName: email, emails: [{ value: email, primary: true }] });

	it("stores the normalized address on create, PUT and PATCH", async () => {
		const { json } = await create("Ceo@Corp.com");
		const id = json.id as string;
		expect((await userRow(id))?.email).toBe("ceo@corp.com");
		await scim("PUT", `/Users/${id}`, { emails: [{ value: "Boss@Corp.com" }] });
		expect((await userRow(id))?.email).toBe("boss@corp.com");
		await patch(`/Users/${id}`, {
			op: "replace",
			path: 'emails[type eq "work"].value',
			value: "Chief@Corp.com",
		});
		expect((await userRow(id))?.email).toBe("chief@corp.com");
	});

	it("rejects a duplicate that differs only in case", async () => {
		await seed("old", { email: "Ceo@Corp.com" });
		expect((await create("ceo@corp.com")).status).toBe(409);
	});

	it("deactivates every account on the same address", async () => {
		await seed("mixed", { email: "Ceo@Corp.com" });
		await seed("lower", { email: "ceo@corp.com" });
		const now = new Date();
		await db
			.insert(sessions)
			.values({ id: "s", userId: "lower", createdAt: now, expiresAt: new Date(+now + 3.6e6) });
		const res = await patch("/Users/mixed", { op: "replace", path: "active", value: false });
		expect(res.status).toBe(200);
		expect((await userRow("lower"))?.banned).toBe(1);
		expect(await db.select().from(sessions)).toHaveLength(0);

		await patch("/Users/mixed", { op: "replace", path: "active", value: true });
		expect((await userRow("mixed"))?.banned).toBe(0);
		expect((await userRow("lower"))?.banned).toBe(0);
	});
});

describe("SCIM PATCH spellings", () => {
	it.each([
		{ op: "replace", path: "Active", value: false },
		{ op: "replace", path: `${CORE}:active`, value: false },
		{ op: "Replace", value: { Active: false } },
		{ op: "replace", value: { [`${CORE}:active`]: false } },
	])("deactivates for %j", async (op) => {
		await seed("u");
		expect((await patch("/Users/u", op)).status).toBe(200);
		expect((await userRow("u"))?.banned).toBe(1);
	});
});

describe("SCIM reactivation", () => {
	it.each([null, "abuse"])("leaves an admin ban (reason %s) in place", async (banReason) => {
		await seed("u", { banned: 1, banReason });
		await scim("PUT", "/Users/u", { active: true });
		await patch("/Users/u", { op: "replace", path: "active", value: true });
		expect((await userRow("u"))?.banned).toBe(1);
		await patch("/Users/u", { op: "replace", path: "active", value: false });
		await patch("/Users/u", { op: "replace", path: "active", value: true });
		expect((await userRow("u"))?.banned).toBe(1);
	});

	it("clears its own ban, including ones written by earlier versions", async () => {
		await seed("u");
		await patch("/Users/u", { op: "replace", path: "active", value: false });
		await patch("/Users/u", { op: "replace", path: "active", value: true });
		expect((await userRow("u"))?.banned).toBe(0);
		await seed("legacy", { banned: 1, metadata: { "scim:active": false } });
		await scim("PUT", "/Users/legacy", { active: true });
		expect((await userRow("legacy"))?.banned).toBe(0);
	});
});

describe("SCIM group PATCH", () => {
	let id: string;
	beforeEach(async () => {
		for (const u of ["a", "b", "c"]) await seed(u);
		const created = await scim("POST", "/Groups", {
			displayName: "Eng",
			members: [{ value: "a" }, { value: "b" }],
		});
		id = created.json.id as string;
	});

	it.each([
		{ op: "replace", path: "members", value: [{ value: "c" }] },
		{ op: "Replace", value: { members: [{ value: "c" }] } },
	])("replaces members for %j", async (op) => {
		expect((await patch(`/Groups/${id}`, op)).status).toBe(200);
		expect(await memberIds(id)).toEqual(["c"]);
	});

	it.each([
		{ op: "replace", path: "nickName", value: "x" },
		{ op: "replace", value: { nickName: "x" } },
		{ op: "move", path: "members" },
	])("answers 400 and changes nothing for %j", async (op) => {
		const res = await patch(`/Groups/${id}`, { op: "remove", path: 'members[value eq "a"]' }, op);
		expect(res.status).toBe(400);
		expect(await memberIds(id)).toEqual(["a", "b"]);
	});
});

describe("SCIM group member writes", () => {
	let id: string;
	beforeEach(async () => {
		for (const u of ["a", "b", "c"]) await seed(u);
		const created = await scim("POST", "/Groups", {
			displayName: "Eng",
			members: [{ value: "a" }, { value: "b" }],
		});
		id = created.json.id as string;
	});

	const own = (userId: string) =>
		db.update(orgMembers).set({ role: "owner" }).where(eq(orgMembers.userId, userId));
	const ownerId = async () => (await db.select().from(organizations))[0]?.ownerId;

	it("does not undo a removal made while an add is in flight", async () => {
		const select = db.select.bind(db);
		// The known-user lookup sits between the PATCH snapshot and its write.
		const spy = vi.spyOn(db, "select").mockImplementation(((fields?: object) => {
			if (fields && Object.keys(fields).join() === "id") {
				const gone = db.delete(orgMembers).where(eq(orgMembers.userId, "a"));
				(gone as unknown as { run(): void }).run();
			}
			return select(fields as never);
		}) as typeof db.select);
		await patch(`/Groups/${id}`, { op: "add", path: "members", value: [{ value: "c" }] });
		spy.mockRestore();
		expect(await memberIds(id)).toEqual(["b", "c"]);
	});

	it.each([
		["PATCH", { schemas: [PATCH], Operations: [{ op: "remove", path: 'members[value eq "a"]' }] }],
		["PUT", { displayName: "New", members: [{ value: "b" }] }],
	])("%s answers 409 when it removes the last owner", async (method, body) => {
		await own("a");
		await db.update(organizations).set({ ownerId: "a" });
		expect((await scim(method, `/Groups/${id}`, body)).status).toBe(409);
		expect(await memberIds(id)).toEqual(["a", "b"]);
		expect((await db.select().from(organizations))[0]?.name).toBe("Eng");
	});

	it("moves ownerId to a remaining owner", async () => {
		await own("a");
		await own("b");
		await db.update(organizations).set({ ownerId: "a" });
		await patch(`/Groups/${id}`, { op: "remove", path: 'members[value eq "a"]' });
		expect(await ownerId()).toBe("b");
	});

	it.each([
		["PUT", { members: [{ value: "ghost" }] }],
		["PUT", { members: [null] }],
		["PATCH", { schemas: [PATCH], Operations: [null] }],
	])("%s answers 400 and changes nothing for %j", async (method, body) => {
		expect((await scim(method, `/Groups/${id}`, body)).status).toBe(400);
		expect(await memberIds(id)).toEqual(["a", "b"]);
	});

	it("answers 400 to a null user PATCH operation", async () => {
		expect((await patch("/Users/a", null)).status).toBe(400);
	});

	it("hides the placeholder owner from the user endpoints", async () => {
		const owner = "u_scim_group_owner";
		for (const query of ["", "?sortBy=userName", '?filter=userName sw "tombstone"']) {
			const list = await scim("GET", `/Users${query}`);
			const ids = (list.json.Resources as Array<{ id: string }>).map((r) => r.id);
			expect(ids).not.toContain(owner);
		}
		expect((await scim("GET", `/Users/${owner}`)).status).toBe(404);
		expect((await scim("PUT", `/Users/${owner}`, { active: true })).status).toBe(404);
		const patched = await patch(`/Users/${owner}`, { op: "replace", path: "active", value: true });
		expect(patched.status).toBe(404);
		expect((await scim("DELETE", `/Users/${owner}`)).status).toBe(404);
		expect((await userRow(owner))?.banned).toBe(1);
	});
});

describe("SCIM deactivation of a temporary ban", () => {
	const until = new Date("2099-01-01T00:00:00Z");
	const toggle = (value: boolean) => patch("/Users/u", { op: "replace", path: "active", value });

	it("restores the expiry on reactivation", async () => {
		await seed("u", { banned: 1, banReason: "abuse", banExpiresAt: until });
		await toggle(false);
		await toggle(false);
		expect((await userRow("u"))?.banExpiresAt).toBeNull();
		await toggle(true);
		expect((await userRow("u"))?.banExpiresAt).toEqual(until);
		expect((await userRow("u"))?.banned).toBe(1);
	});

	it("keeps a later permanent ban permanent", async () => {
		await seed("u", { banned: 1, banReason: "abuse", banExpiresAt: until });
		await toggle(false);
		await createAdminModule({}, db).banUser("u", "abuse");
		await toggle(true);
		expect((await userRow("u"))?.banExpiresAt).toBeNull();
	});
});
