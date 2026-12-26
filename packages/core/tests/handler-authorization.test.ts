import { createRequestUserResolver } from "../src/auth/request-user.js";
/** Built-in management handlers authorise the session user and ignore caller supplied identities. */

import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { createAdminModule } from "../src/auth/admin.js";
import { admin as adminPlugin } from "../src/auth/admin-plugin.js";
import { deviceAuth } from "../src/auth/device-auth.js";
import { createEventStreamModule } from "../src/auth/event-stream.js";
import { createOrgModule } from "../src/auth/organization.js";
import { organization } from "../src/auth/organization-plugin.js";
import { createSsoModule } from "../src/auth/sso.js";
import { ssoConnections, users } from "../src/db/schema.js";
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

describe("headless SSO connection routes", () => {
	const input = { orgId: "org_1", providerId: "p", type: "oidc", domain: "acme.com" };

	async function setup(authorize?: (request: Request) => Promise<boolean>) {
		const fx = await sessionFixture(["root", "user"]);
		const sso = createSsoModule({ authorizeConnectionRoutes: authorize }, fx.db, {
			access: {
				sessionManager: fx.sessions,
				resolveUser: createRequestUserResolver(fx.db, fx.sessions, null),
				isAdmin: async (id) => id === "root",
			},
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

	it("leaves the decision to authorizeConnectionRoutes when set", async () => {
		const { call } = await setup(async () => true);
		expect((await call("POST", "/auth/sso/connections", input))?.status).toBe(201);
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
		// The default admin role has no members:roles.
		expect(await as("boss", "PATCH", `${base}/members/member`, { role: "viewer" })).toBe(403);
		expect(await as("owner", "PATCH", `${base}/members/member`, { role: "viewer" })).toBe(200);
		expect(await as("owner", "PATCH", `${base}/members/boss`, { role: "owner" })).toBe(200);
	});
});
