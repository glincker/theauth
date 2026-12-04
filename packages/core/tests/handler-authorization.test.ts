/** Built-in management handlers authorise the session user and ignore caller supplied identities. */

import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { createAdminModule } from "../src/auth/admin.js";
import { admin as adminPlugin } from "../src/auth/admin-plugin.js";
import { createApiKeyManagerModule } from "../src/auth/api-key-manager.js";
import { deviceAuth } from "../src/auth/device-auth.js";
import { createEventStreamModule } from "../src/auth/event-stream.js";
import { createOrgModule } from "../src/auth/organization.js";
import { organization } from "../src/auth/organization-plugin.js";
import { createSsoModule } from "../src/auth/sso.js";
import { apiKeys, ssoConnections, users } from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";

const IMPERSONATION = { sessionType: "impersonation" };

describe("headless admin routes", () => {
	async function setup() {
		const fx = await sessionFixture(["root", "root2", "user"]);
		const admin = createAdminModule({ adminUserIds: ["root", "root2"] }, fx.db, fx.sessions);
		return { ...fx, call: fx.caller(admin.handleRequest) };
	}
	const routes: [string, string][] = [
		["GET", "/auth/admin/users"],
		["GET", "/auth/admin/users/user"],
		["POST", "/auth/admin/users/user/ban"],
		["POST", "/auth/admin/users/user/unban"],
		["DELETE", "/auth/admin/users/user"],
		["POST", "/auth/admin/impersonate/user"],
	];

	it("refuses anonymous, non admin and impersonation callers", async () => {
		const { db, call, tokenFor } = await setup();
		const user = await tokenFor("user");
		const impersonating = await tokenFor("root2", IMPERSONATION);
		for (const [method, path] of routes) {
			const body = method === "GET" ? undefined : { adminUserId: "root" };
			expect((await call(method, path, body))?.status, path).toBe(401);
			expect((await call(method, path, body, user))?.status, path).toBe(403);
			expect((await call(method, path, body, impersonating))?.status, path).toBe(403);
		}
		const row = (await db.select().from(users).where(eq(users.id, "user")))[0];
		expect(row?.banned ?? 0).toBe(0);
	});

	it("impersonates as the session admin, whatever the body says", async () => {
		const { call, tokenFor, sessions } = await setup();
		const res = await call(
			"POST",
			"/auth/admin/impersonate/user",
			{ adminUserId: "root2" },
			await tokenFor("root"),
		);
		expect(res?.status).toBe(200);
		const body = (await res?.json()) as { session: { token: string } };
		expect((await sessions.validate(body.session.token))?.metadata?.adminUserId).toBe("root");
	});
});

describe("headless API key routes", () => {
	async function setup() {
		const fx = await sessionFixture(["victim", "attacker"]);
		const keys = createApiKeyManagerModule({}, fx.db, fx.sessions);
		const victimKey = await keys.create({ userId: "victim", name: "v", permissions: ["a"] });
		return { ...fx, keys, victimKey, call: fx.caller(keys.handleRequest) };
	}

	it("refuses every route without a session", async () => {
		const { call, victimKey } = await setup();
		const id = victimKey.apiKey.id;
		for (const [method, path] of [
			["POST", "/auth/api-keys"],
			["GET", "/auth/api-keys/victim"],
			["DELETE", `/auth/api-keys/${id}`],
			["POST", `/auth/api-keys/${id}/rotate`],
		] as const) {
			const body = method === "POST" ? { userId: "victim", name: "x", permissions: [] } : undefined;
			expect((await call(method, path, body))?.status, path).toBe(401);
		}
	});

	it("keeps a signed-in user to their own keys", async () => {
		const { db, call, tokenFor, victimKey } = await setup();
		const token = await tokenFor("attacker");
		const id = victimKey.apiKey.id;
		const made = await call(
			"POST",
			"/auth/api-keys",
			{ userId: "victim", name: "x", permissions: [] },
			token,
		);
		expect(made?.status).toBe(201);
		expect(await db.select().from(apiKeys).where(eq(apiKeys.userId, "victim"))).toHaveLength(1);
		expect((await call("GET", "/auth/api-keys/victim", undefined, token))?.status).toBe(403);
		expect((await call("DELETE", `/auth/api-keys/${id}`, undefined, token))?.status).toBe(404);
		expect((await call("POST", `/auth/api-keys/${id}/rotate`, {}, token))?.status).toBe(404);
		expect(await db.select().from(apiKeys).where(eq(apiKeys.id, id))).toHaveLength(1);
		expect((await call("GET", "/auth/api-keys/attacker", undefined, token))?.status).toBe(200);
	});
});

describe("headless organization routes", () => {
	async function setup() {
		const fx = await sessionFixture(["owner", "boss", "member", "outsider", "invitee"]);
		await fx.db.update(users).set({ emailVerified: 1 }).where(eq(users.id, "invitee"));
		const org = createOrgModule({ authorizeMemberAttach: () => true }, fx.db, fx.sessions);
		const { id } = await org.create({ name: "Acme", slug: "acme", ownerId: "owner" });
		await org.addMember(id, "boss", "admin");
		await org.addMember(id, "member", "member");
		const invitation = await org.invite({
			orgId: id,
			email: "invitee@example.com",
			role: "member",
			invitedBy: "owner",
		});
		const call = fx.caller(org.handleRequest);
		const as = async (user: string, method: string, path: string, body?: unknown) =>
			(await call(method, path, body, await fx.tokenFor(user)))?.status;
		return { ...fx, org, id, invitation, call, as };
	}

	it("refuses every route without a session", async () => {
		const { call, id, invitation } = await setup();
		const base = `/auth/org/${id}`;
		for (const [method, path] of [
			["POST", "/auth/org"],
			["GET", "/auth/org/user/owner"],
			["GET", base],
			["PATCH", base],
			["DELETE", base],
			["POST", `${base}/members`],
			["GET", `${base}/members`],
			["PATCH", `${base}/members/member`],
			["DELETE", `${base}/members/member`],
			["POST", `${base}/invite`],
			["GET", `${base}/invitations`],
			["GET", `${base}/permissions/owner/org:delete`],
			["POST", `${base}/roles`],
			["GET", `${base}/roles`],
			["POST", `/auth/org/invite/${invitation.id}/accept`],
			["DELETE", `/auth/org/invite/${invitation.id}`],
		] as const) {
			const body = method === "GET" ? undefined : { userId: "outsider", role: "owner" };
			expect((await call(method, path, body))?.status, `${method} ${path}`).toBe(401);
		}
	});

	it("keeps outsiders out", async () => {
		const { as, id, invitation } = await setup();
		const base = `/auth/org/${id}`;
		expect(await as("outsider", "GET", base)).toBe(403);
		expect(await as("outsider", "GET", `${base}/members`)).toBe(403);
		expect(await as("outsider", "GET", "/auth/org/user/owner")).toBe(403);
		expect(await as("outsider", "DELETE", base)).toBe(403);
		expect(
			await as("outsider", "POST", `${base}/members`, { userId: "outsider", role: "member" }),
		).toBe(403);
		expect(await as("outsider", "DELETE", `/auth/org/invite/${invitation.id}`)).toBe(403);
		expect(
			await as("outsider", "POST", `/auth/org/invite/${invitation.id}/accept`, {
				userId: "invitee",
			}),
		).toBe(403);
	});

	it("limits what members and admins may do", async () => {
		const { as, id } = await setup();
		const base = `/auth/org/${id}`;
		expect(
			await as("member", "POST", `${base}/invite`, { email: "x@example.com", role: "member" }),
		).toBe(403);
		expect(
			await as("boss", "POST", `${base}/invite`, { email: "x@example.com", role: "owner" }),
		).toBe(403);
		expect(await as("boss", "POST", `${base}/members`, { userId: "outsider", role: "owner" })).toBe(
			403,
		);
		expect(await as("boss", "PATCH", `${base}/members/boss`, { role: "owner" })).toBe(403);
		expect(await as("boss", "DELETE", `${base}/members/owner`)).toBe(403);
		expect(
			await as("boss", "POST", `${base}/roles`, { name: "r", permissions: ["org:delete"] }),
		).toBe(403);
		expect(await as("boss", "DELETE", base)).toBe(403);
		expect(
			await as("boss", "POST", `${base}/members`, { userId: "outsider", role: "member" }),
		).toBe(201);
		expect(await as("member", "DELETE", `${base}/members/member`)).toBe(200);
		expect(await as("owner", "PATCH", `${base}/members/boss`, { role: "owner" })).toBe(200);
	});

	it("uses the session user as owner, inviter and invitee", async () => {
		const { call, tokenFor, org, id, invitation } = await setup();
		const outsider = await tokenFor("outsider");
		const made = await call(
			"POST",
			"/auth/org",
			{ name: "B", slug: "b", ownerId: "owner" },
			outsider,
		);
		expect(((await made?.json()) as { ownerId: string }).ownerId).toBe("outsider");
		const invited = await call(
			"POST",
			`/auth/org/${id}/invite`,
			{ email: "y@example.com", role: "member", invitedBy: "outsider" },
			await tokenFor("owner"),
		);
		expect(((await invited?.json()) as { invitedBy: string }).invitedBy).toBe("owner");
		const accepted = await call(
			"POST",
			`/auth/org/invite/${invitation.id}/accept`,
			{ userId: "outsider" },
			await tokenFor("invitee"),
		);
		expect(accepted?.status).toBe(201);
		expect(await org.getMember(id, "invitee")).not.toBeNull();
		expect(await org.getMember(id, "outsider")).toBeNull();
	});
});

describe("headless SSO connection routes", () => {
	const input = { orgId: "org_1", providerId: "p", type: "oidc", domain: "acme.com" };

	async function setup(hook?: (ctx: { userId: string; orgId: string }) => boolean) {
		const fx = await sessionFixture(["root", "user"]);
		const sso = createSsoModule({ ...(hook && { authorizeManagement: hook }) }, fx.db, {
			sessionManager: fx.sessions,
			isAdmin: async (id) => id === "root",
		});
		return { ...fx, call: fx.caller(sso.handleRequest) };
	}

	it("allows only a global admin by default", async () => {
		const { db, call, tokenFor } = await setup();
		const user = await tokenFor("user");
		for (const [method, path] of [
			["POST", "/auth/sso/connections"],
			["GET", "/auth/sso/connections/org_1"],
			["DELETE", "/auth/sso/connections/sso_x"],
		] as const) {
			const body = method === "POST" ? input : undefined;
			expect((await call(method, path, body))?.status, path).toBe(401);
			expect((await call(method, path, body, user))?.status, path).toBe(403);
		}
		expect(await db.select().from(ssoConnections)).toHaveLength(0);
		const res = await call("POST", "/auth/sso/connections", input, await tokenFor("root"));
		expect(res?.status).toBe(201);
	});

	it("lets authorizeManagement decide per organization", async () => {
		const { call, tokenFor } = await setup(({ orgId }) => orgId === "org_1");
		const user = await tokenFor("user");
		expect((await call("POST", "/auth/sso/connections", input, user))?.status).toBe(201);
		expect((await call("GET", "/auth/sso/connections/org_2", undefined, user))?.status).toBe(403);
	});

	it("refuses when nothing can authorise", async () => {
		const fx = await sessionFixture(["root"]);
		const sso = createSsoModule({}, fx.db);
		const res = await fx.caller(sso.handleRequest)("GET", "/auth/sso/connections/org_1");
		expect(res?.status).toBe(401);
	});
});

describe("event stream authentication", () => {
	it("refuses any token when no validator is configured", async () => {
		const { db } = await sessionFixture([]);
		const stream = createEventStreamModule({ db });
		const res = stream.handleRequest(
			new Request("http://localhost/events/stream", {
				headers: { accept: "text/event-stream", authorization: "Bearer anything" },
			}),
		);
		expect(await res?.text()).toContain("UNAUTHORIZED");
		expect(stream.getConnectionCount()).toBe(0);
		stream.close();
	});
});

describe("plugin routes", () => {
	async function setup() {
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			auth: { session: { secret: TEST_SESSION_SECRET } },
			plugins: [
				adminPlugin({ adminUserIds: ["root", "root2"] }),
				organization(),
				deviceAuth({ verificationUri: "http://localhost/device" }),
			],
		});
		const now = new Date();
		for (const id of ["root", "root2", "owner", "boss", "member"]) {
			await theauth.db
				.insert(users)
				.values({ id, email: `${id}@example.com`, createdAt: now, updatedAt: now });
		}
		const as = async (
			user: string,
			method: string,
			path: string,
			body?: unknown,
			metadata?: Record<string, unknown>,
		) => {
			const created = await theauth.auth.session?.create(user, metadata);
			const res = await theauth.plugins.handleRequest(
				new Request(`http://localhost${path}`, {
					method,
					headers: {
						"Content-Type": "application/json",
						Authorization: `Bearer ${created?.token}`,
					},
					...(body !== undefined && { body: JSON.stringify(body) }),
				}),
			);
			return res?.status;
		};
		return { theauth, as };
	}

	it("does not let an impersonation session mint further sessions", async () => {
		const { as } = await setup();
		expect(
			await as("root2", "POST", "/auth/admin/users/owner/impersonate", {}, IMPERSONATION),
		).toBe(403);
		expect(
			await as(
				"owner",
				"POST",
				"/auth/device/authorize",
				{ user_code: "AAAA-BBBB" },
				IMPERSONATION,
			),
		).toBe(403);
	});

	it("keeps the owner role in the hands of owners", async () => {
		const { theauth, as } = await setup();
		const org = createOrgModule({}, theauth.db);
		const { id } = await org.create({ name: "Acme", slug: "acme", ownerId: "owner" });
		await org.addMember(id, "boss", "admin");
		await org.addMember(id, "member", "member");
		const base = `/auth/org/${id}`;
		expect(await as("boss", "PATCH", `${base}/members/boss`, { role: "owner" })).toBe(403);
		expect(await as("boss", "PATCH", `${base}/members/owner`, { role: "member" })).toBe(403);
		expect(await as("boss", "DELETE", `${base}/members/owner`)).toBe(403);
		expect(
			await as("boss", "POST", `${base}/invite`, { email: "z@example.com", role: "owner" }),
		).toBe(403);
		expect(await as("boss", "PATCH", `${base}/members/member`, { role: "viewer" })).toBe(200);
		expect(await as("owner", "PATCH", `${base}/members/boss`, { role: "owner" })).toBe(200);
	});
});
