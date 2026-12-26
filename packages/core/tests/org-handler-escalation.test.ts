/**
 * Wave 8 review probes for the org `handleRequest` with a resolver: an invitation belongs to the
 * invited email, an admin cannot reach owner level, and invitation ids (bearer links) are admin only.
 */
import { beforeEach, describe, expect, it } from "vitest";
import { createOrgModule } from "../src/auth/organization.js";
import { mayGrantRole } from "../src/auth/organization-grant.js";
import type { Database } from "../src/db/database.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { users } from "../src/db/schema.js";

const as = (id: string | null) => async () => (id ? { id } : null);
const req = (path: string, init?: RequestInit) => new Request(`http://localhost${path}`, init);
const send = (method: string, path: string, body: unknown) =>
	req(path, {
		method,
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify(body),
	});

let db: Database;

beforeEach(async () => {
	db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const now = new Date();
	for (const id of ["owner", "admin", "member", "mallory", "invitee"]) {
		await db.insert(users).values({
			id,
			email: `${id}@example.com`,
			emailVerified: id === "invitee" ? 1 : 0,
			createdAt: now,
			updatedAt: now,
		});
	}
});

async function seedOrg() {
	const core = createOrgModule({}, db);
	const org = await core.create({ name: "Acme", slug: "acme", ownerId: "owner" });
	await core.addMember(org.id, "admin", "admin");
	await core.addMember(org.id, "member", "member");
	const as_ = (id: string) =>
		createOrgModule({ authorizeMemberAttach: () => true }, db, { resolveUser: as(id) });
	return { core, org, as: as_ };
}

describe("invitation acceptance is bound to the invited email", () => {
	it("a signed-in user with someone else's invitation id cannot join", async () => {
		const { core, org, as: user } = await seedOrg();
		const inv = await core.invite({
			orgId: org.id,
			email: "invitee@example.com",
			role: "admin",
			invitedBy: "owner",
		});
		const stolen = await user("mallory").handleRequest(
			send("POST", `/auth/org/invite/${inv.id}/accept`, {}),
		);
		expect(stolen?.status).toBe(403);
		expect(await core.getMember(org.id, "mallory")).toBeNull();

		const own = await user("invitee").handleRequest(
			send("POST", `/auth/org/invite/${inv.id}/accept`, {}),
		);
		expect(own?.status).toBe(201);
	});

	it("matches the email without regard to case", async () => {
		const { core, org, as: user } = await seedOrg();
		const inv = await core.invite({
			orgId: org.id,
			email: "Invitee@Example.com",
			role: "member",
			invitedBy: "owner",
		});
		const res = await user("invitee").handleRequest(
			send("POST", `/auth/org/invite/${inv.id}/accept`, {}),
		);
		expect(res?.status).toBe(201);
	});

	it("an invitation is accepted once", async () => {
		const { core, org, as: user } = await seedOrg();
		const inv = await core.invite({
			orgId: org.id,
			email: "invitee@example.com",
			role: "member",
			invitedBy: "owner",
		});
		await core.acceptInvitation(inv.id, "invitee");
		await expect(core.acceptInvitation(inv.id, "invitee")).rejects.toThrow(/not pending/);
		const again = await user("invitee").handleRequest(
			send("POST", `/auth/org/invite/${inv.id}/accept`, {}),
		);
		expect(again?.status).toBe(400);
	});
});

describe("invitation ids are visible to owners and admins only", () => {
	it("a plain member cannot list pending invitations", async () => {
		const { core, org, as: user } = await seedOrg();
		await core.invite({
			orgId: org.id,
			email: "x@example.com",
			role: "member",
			invitedBy: "owner",
		});
		expect(
			(await user("member").handleRequest(req(`/auth/org/${org.id}/invitations`)))?.status,
		).toBe(403);
		expect(
			(await user("admin").handleRequest(req(`/auth/org/${org.id}/invitations`)))?.status,
		).toBe(200);
	});
});

describe("an admin cannot reach owner level", () => {
	it("cannot promote anyone to owner", async () => {
		const { org, as: user } = await seedOrg();
		const admin = user("admin");
		expect(
			(
				await admin.handleRequest(
					send("PATCH", `/auth/org/${org.id}/members/admin`, { role: "owner" }),
				)
			)?.status,
		).toBe(403);
		expect(
			(
				await admin.handleRequest(
					send("POST", `/auth/org/${org.id}/members`, { userId: "mallory", role: "owner" }),
				)
			)?.status,
		).toBe(403);
		expect(
			(
				await admin.handleRequest(
					send("POST", `/auth/org/${org.id}/invite`, { email: "m@example.com", role: "owner" }),
				)
			)?.status,
		).toBe(403);
	});

	it("cannot demote or remove an owner, or delete the org", async () => {
		const { core, org, as: user } = await seedOrg();
		await core.addMember(org.id, "mallory", "owner");
		const admin = user("admin");
		expect(
			(
				await admin.handleRequest(
					send("PATCH", `/auth/org/${org.id}/members/owner`, { role: "member" }),
				)
			)?.status,
		).toBe(403);
		expect(
			(await admin.handleRequest(req(`/auth/org/${org.id}/members/owner`, { method: "DELETE" })))
				?.status,
		).toBe(403);
		expect(
			(await admin.handleRequest(req(`/auth/org/${org.id}`, { method: "DELETE" })))?.status,
		).toBe(403);
		expect((await core.getMember(org.id, "owner"))?.role).toBe("owner");
		expect(await core.get(org.id)).not.toBeNull();
	});

	it("an owner can still do all of it, and an admin still manages members", async () => {
		const { org, as: user } = await seedOrg();
		const owner = user("owner");
		const admin = user("admin");
		expect(
			(
				await admin.handleRequest(
					send("POST", `/auth/org/${org.id}/members`, { userId: "mallory", role: "member" }),
				)
			)?.status,
		).toBe(201);
		expect(
			(
				await owner.handleRequest(
					send("PATCH", `/auth/org/${org.id}/members/admin`, { role: "owner" }),
				)
			)?.status,
		).toBe(200);
		expect(
			(await owner.handleRequest(req(`/auth/org/${org.id}`, { method: "DELETE" })))?.status,
		).toBe(200);
	});
});

describe("organization routes take the organization from the path", () => {
	const post = (path: string, body: unknown) => send("POST", path, body);

	it("ignores an orgId in the invite body", async () => {
		const { core, org, as: user } = await seedOrg();
		const own = await core.create({ name: "Own", slug: "own", ownerId: "mallory" });
		const res = await user("mallory").handleRequest(
			post(`/auth/org/${own.id}/invite`, {
				email: "mallory@example.com",
				role: "owner",
				orgId: org.id,
				invitedBy: "owner",
			}),
		);
		expect(res?.status).toBe(201);
		expect(await res?.json()).toMatchObject({ orgId: own.id, invitedBy: "mallory" });
		expect(await core.listInvitations(org.id)).toHaveLength(0);
	});

	it("refuses a role that is not a string", async () => {
		const { core, org, as: user } = await seedOrg();
		const res = await user("admin").handleRequest(
			post(`/auth/org/${org.id}/invite`, { email: "x@example.com", role: ["owner"] }),
		);
		expect(res?.status).toBe(400);
		expect(await core.listInvitations(org.id)).toHaveLength(0);
	});

	it("refuses a role definition whose name is not a string", async () => {
		const { core, org, as: user } = await seedOrg();
		const res = await user("owner").handleRequest(
			post(`/auth/org/${org.id}/roles`, { name: 7, permissions: ["billing:manage"] }),
		);
		expect(res?.status).toBe(400);
		expect((await core.getRoles(org.id)).map((r) => r.name)).not.toContain("7");
	});
});

describe("organization routes check permissions", () => {
	it("refuses admins what the admin role does not grant", async () => {
		const { org, as: user } = await seedOrg();
		const admin = user("admin");
		const base = `/auth/org/${org.id}`;
		for (const [method, path, body] of [
			["PATCH", base, { name: "New" }],
			["PATCH", `${base}/members/member`, { role: "viewer" }],
			["POST", `${base}/roles`, { name: "r", permissions: [] }],
		] as const) {
			expect((await admin.handleRequest(send(method, path, body)))?.status, path).toBe(403);
		}
	});

	it("answers permission questions about others to inviters only", async () => {
		const { org, as: user } = await seedOrg();
		const ask = async (actor: string, about: string) =>
			(await user(actor).handleRequest(req(`/auth/org/${org.id}/permissions/${about}/org:delete`)))
				?.status;
		expect(await ask("member", "owner")).toBe(403);
		expect(await ask("member", "member")).toBe(200);
		expect(await ask("admin", "owner")).toBe(200);
	});

	it("does not treat an unknown role as one with no permissions", async () => {
		const { core } = await seedOrg();
		const org = await core.create({ name: "B", slug: "b", ownerId: "member" });
		await core.addMember(org.id, "admin", "admin");
		const ranks = {
			getMember: core.getMember,
			getRoles: core.getRoles,
			hasPermission: core.hasPermission,
		};
		expect(await mayGrantRole(ranks, org.id, "admin", "no-such-role")).toBe(false);
	});
});

describe("organization routes, session user only", () => {
	it("keeps outsiders out", async () => {
		const { org, as: user } = await seedOrg();
		const outsider = user("mallory");
		const base = `/auth/org/${org.id}`;
		for (const [method, path] of [
			["GET", base],
			["GET", `${base}/members`],
			["GET", `${base}/roles`],
			["GET", "/auth/org/user/owner"],
			["DELETE", base],
		] as const) {
			expect((await outsider.handleRequest(req(path, { method })))?.status, path).toBe(403);
		}
		const join = send("POST", `${base}/members`, { userId: "mallory", role: "member" });
		expect((await outsider.handleRequest(join))?.status).toBe(403);
	});

	it("uses the session user as owner", async () => {
		const { as: user } = await seedOrg();
		const made = await user("mallory").handleRequest(
			send("POST", "/auth/org", { name: "B", slug: "b" }),
		);
		expect(await made?.json()).toMatchObject({ ownerId: "mallory" });
	});

	it("refuses every route without a signed-in user", async () => {
		const { org } = await seedOrg();
		const anonymous = createOrgModule({}, db, { resolveUser: as(null) });
		const base = `/auth/org/${org.id}`;
		for (const [method, path] of [
			["POST", "/auth/org"],
			["GET", base],
			["PATCH", base],
			["DELETE", base],
			["POST", `${base}/members`],
			["POST", `${base}/invite`],
			["GET", `${base}/permissions/owner/org:delete`],
			["POST", `${base}/roles`],
		] as const) {
			const res = await anonymous.handleRequest(req(path, { method }));
			expect(res?.status, `${method} ${path}`).toBe(401);
		}
	});
});

describe("organization routes, session user only", () => {
	it("keeps outsiders out", async () => {
		const { org, as: user } = await seedOrg();
		const outsider = user("mallory");
		const base = `/auth/org/${org.id}`;
		for (const path of [base, `${base}/members`, `${base}/roles`, "/auth/org/user/owner"]) {
			expect((await outsider.handleRequest(req(path)))?.status, path).toBe(403);
		}
		expect((await outsider.handleRequest(req(base, { method: "DELETE" })))?.status).toBe(403);
		const join = send("POST", `${base}/members`, { userId: "mallory", role: "member" });
		expect((await outsider.handleRequest(join))?.status).toBe(403);
	});

	it("uses the session user as owner", async () => {
		const { as: user } = await seedOrg();
		const made = await user("mallory").handleRequest(
			send("POST", "/auth/org", { name: "B", slug: "b" }),
		);
		expect(await made?.json()).toMatchObject({ ownerId: "mallory" });
	});

	it("refuses every route without a signed-in user", async () => {
		const { org } = await seedOrg();
		const anonymous = createOrgModule({}, db, { resolveUser: as(null) });
		const base = `/auth/org/${org.id}`;
		for (const [method, path] of [
			["POST", "/auth/org"],
			["GET", base],
			["PATCH", base],
			["DELETE", base],
			["POST", `${base}/members`],
			["POST", `${base}/invite`],
			["GET", `${base}/permissions/owner/org:delete`],
			["POST", `${base}/roles`],
		] as const) {
			const res = await anonymous.handleRequest(req(path, { method }));
			expect(res?.status, `${method} ${path}`).toBe(401);
		}
	});
});
