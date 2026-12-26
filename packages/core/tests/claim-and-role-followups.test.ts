import { eq, sql } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { claimVerifiedMailbox } from "../src/auth/email-claim.js";
import { createEmailVerificationModule } from "../src/auth/email-verification.js";
import { createOneTimeTokenModule } from "../src/auth/one-time-token.js";
import type { OrgConfig } from "../src/auth/organization.js";
import { createOrgModule } from "../src/auth/organization.js";
import { organization } from "../src/auth/organization-plugin.js";
import { createRequestUserResolver } from "../src/auth/request-user.js";
import {
	apiKeys,
	oauthAuthorizationCodes,
	oauthClients,
	oneTimeTokens,
	sessions as sessionRows,
	totpRecords,
	users,
} from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";

type Db = Awaited<ReturnType<typeof sessionFixture>>["db"];

function emailAccount(db: Db, userId: string, verified: 0 | 1) {
	db.run(
		sql.raw(
			"CREATE TABLE IF NOT EXISTS theauth_email_accounts (user_id TEXT, password_hash TEXT, email_verified INTEGER, verification_token TEXT, reset_token TEXT, updated_at INTEGER)",
		),
	);
	db.run(
		sql.raw(
			`INSERT INTO theauth_email_accounts VALUES ('${userId}', 'salt:hash', ${verified}, NULL, NULL, 0)`,
		),
	);
}

const verifiedFlag = async (db: Db, id: string) =>
	(await db.select().from(users).where(eq(users.id, id)))[0]?.emailVerified;

async function plantTotp(db: Db, userId: string) {
	const now = new Date();
	await db.insert(totpRecords).values({
		userId,
		secret: "S",
		enabled: true,
		backupCodes: [],
		createdAt: now,
		updatedAt: now,
	});
}

async function plantKey(db: Db, userId: string, id: string) {
	await db.insert(apiKeys).values({
		id,
		userId,
		name: "n",
		keyHash: id,
		keyPrefix: "p",
		permissions: [],
		createdAt: new Date(),
	});
}

describe("mailbox claim", () => {
	it("keeps the credentials of an account the email package already verified", async () => {
		const { db } = await sessionFixture(["user"]);
		emailAccount(db, "user", 1);
		await plantTotp(db, "user");
		await claimVerifiedMailbox(db, "user", { keepUnverifiedCredentials: false });
		expect(await db.select().from(totpRecords)).toHaveLength(1);
		expect(db.all(sql.raw("SELECT password_hash FROM theauth_email_accounts"))[0]).toEqual({
			password_hash: "salt:hash",
		});
		expect(await verifiedFlag(db, "user")).toBe(1);
	});

	it("removes what is planted while the claim is running", async () => {
		const { db, sessions } = await sessionFixture(["user"]);
		await plantKey(db, "user", "before");
		let planted = false;
		const racing = new Proxy(db, {
			get(target, prop, receiver) {
				const value: unknown = Reflect.get(target, prop, receiver);
				if (prop !== "delete") return typeof value === "function" ? value.bind(target) : value;
				return (table: unknown) => {
					const builder = target.delete(table as typeof apiKeys);
					if (table !== totpRecords || planted) return builder;
					planted = true;
					return {
						where: async (condition: Parameters<typeof builder.where>[0]) => {
							// A request already past authentication lands after earlier tables were cleared.
							await sessions.create("user");
							await plantKey(db, "user", "during");
							return builder.where(condition);
						},
					};
				};
			},
		});
		await claimVerifiedMailbox(racing, "user", { keepUnverifiedCredentials: false }, (id) =>
			sessions.revokeAll(id),
		);
		expect(planted).toBe(true);
		expect(await db.select().from(sessionRows)).toHaveLength(0);
		expect(await db.select().from(apiKeys)).toHaveLength(0);
	});

	it("removes passwords before it ends sessions", async () => {
		const { db } = await sessionFixture(["user"]);
		emailAccount(db, "user", 0);
		let seen: unknown;
		await claimVerifiedMailbox(db, "user", { keepUnverifiedCredentials: false }, async () => {
			seen ??= db.all(sql.raw("SELECT password_hash FROM theauth_email_accounts"))[0];
		});
		expect(seen).toEqual({ password_hash: "cleared" });
	});

	it("drops sign-in codes already issued for the account", async () => {
		const { db } = await sessionFixture(["user", "other"]);
		const tokens = createOneTimeTokenModule({}, db);
		for (const userId of ["user", "other"]) {
			await tokens.createToken({
				purpose: "custom",
				identifier: "mobile-oauth:exchange",
				metadata: { userId, challenge: "c" },
				ttlSeconds: 60,
			});
		}
		const now = new Date();
		await db.insert(oauthClients).values({
			id: "c",
			clientId: "c",
			redirectUris: ["https://app.example.com/cb"],
			createdAt: now,
			updatedAt: now,
		});
		await db.insert(oauthAuthorizationCodes).values({
			id: "a",
			code: "code",
			clientId: "c",
			userId: "user",
			redirectUri: "https://app.example.com/cb",
			scopes: "openid",
			expiresAt: new Date(Date.now() + 60_000),
			createdAt: now,
		});
		await claimVerifiedMailbox(db, "user", { keepUnverifiedCredentials: false });
		const left = await db.select().from(oneTimeTokens);
		expect(left.map((t) => t.metadata?.userId)).toEqual(["other"]);
		expect(await db.select().from(oauthAuthorizationCodes)).toHaveLength(0);
	});
});

describe("email verification", () => {
	async function build() {
		const fx = await sessionFixture(["user"]);
		const sent: string[] = [];
		const verification = createEmailVerificationModule(
			{
				verifyUrl: "https://app.example.com/verify",
				sendVerificationEmail: async (_email, token) => void sent.push(token),
			},
			fx.db,
			createOneTimeTokenModule({}, fx.db),
		);
		return { ...fx, verification, sent };
	}

	it("does not verify an account with a token mailed to another address", async () => {
		const { db, verification, sent } = await build();
		await verification.sendVerification("user", "someone-else@example.com");
		const result = await verification.verify(sent[0] ?? "");
		expect(result.success).toBe(false);
		expect(await verifiedFlag(db, "user")).not.toBe(1);
	});

	it("still verifies the account's own address", async () => {
		const { db, verification, sent } = await build();
		await verification.sendVerification("user", "User@Example.com");
		expect((await verification.verify(sent[0] ?? "")).success).toBe(true);
		expect(await verifiedFlag(db, "user")).toBe(1);
	});
});

describe("headless organization invitations", () => {
	async function build(config: OrgConfig = {}) {
		const fx = await sessionFixture(["owner", "inviter", "invitee"]);
		const org = createOrgModule(
			{
				...config,
				defaultRoles: [
					{ name: "owner", permissions: ["members:invite"] },
					{ name: "recruiter", permissions: ["members:invite"] },
					{ name: "member", permissions: [] },
				],
			},
			fx.db,
			{ resolveUser: createRequestUserResolver(fx.db, fx.sessions, null) },
		);
		const { id } = await org.create({ name: "Acme", slug: "acme", ownerId: "owner" });
		await org.addMember(id, "inviter", "recruiter");
		const invite = (role: string) =>
			org.invite({ orgId: id, email: "invitee@example.com", role, invitedBy: "owner" });
		const call = fx.caller(org.handleRequest);
		const as = async (user: string, method: string, path: string, body?: unknown) =>
			(await call(method, path, body, await fx.tokenFor(user)))?.status;
		return { ...fx, org, id, invite, as };
	}

	it("are not accepted by an account that has not proven the address", async () => {
		const { org, id, invite, as } = await build();
		const { id: invitation } = await invite("member");
		expect(await as("invitee", "POST", `/auth/org/invite/${invitation}/accept`, {})).toBe(403);
		expect(await org.getMember(id, "invitee")).toBeNull();
	});

	it("are accepted once the address is verified", async () => {
		const { db, invite, as } = await build();
		await db.update(users).set({ emailVerified: 1 }).where(eq(users.id, "invitee"));
		const { id } = await invite("member");
		expect(await as("invitee", "POST", `/auth/org/invite/${id}/accept`, {})).toBe(201);
	});

	it("count an address the email package verified", async () => {
		const { db, invite, as } = await build();
		emailAccount(db, "invitee", 1);
		const { id } = await invite("member");
		expect(await as("invitee", "POST", `/auth/org/invite/${id}/accept`, {})).toBe(201);
	});

	it("can be opened to unverified accounts by config", async () => {
		const { invite, as } = await build({ allowUnverifiedInvitationAccept: true });
		const { id } = await invite("member");
		expect(await as("invitee", "POST", `/auth/org/invite/${id}/accept`, {})).toBe(201);
	});

	it("cannot be revoked by someone who could not have sent them", async () => {
		const { invite, as } = await build();
		const { id } = await invite("owner");
		expect(await as("inviter", "DELETE", `/auth/org/invite/${id}`)).toBe(403);
		expect(await as("owner", "DELETE", `/auth/org/invite/${id}`)).toBe(200);
	});
});

const ROLES = [
	{ name: "owner", permissions: ["org:delete", "members:invite", "members:roles"] },
	{ name: "admin", permissions: ["members:invite", "members:roles", "roles:manage"] },
	{ name: "billing", permissions: ["org:delete"] },
	{ name: "member", permissions: [] },
];

describe("organization() plugin role ranking", () => {
	async function build() {
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			auth: { session: { secret: TEST_SESSION_SECRET } },
			org: { defaultRoles: ROLES },
			plugins: [organization({ defaultRoles: ROLES })],
		});
		const now = new Date();
		for (const id of ["owner", "admin", "holder", "member"]) {
			await theauth.db
				.insert(users)
				.values({ id, email: `${id}@example.com`, createdAt: now, updatedAt: now });
		}
		const org = theauth.org;
		if (!org) throw new Error("org module missing");
		const { id } = await org.create({ name: "Acme", slug: "acme", ownerId: "owner" });
		await org.addMember(id, "admin", "admin");
		await org.addMember(id, "holder", "billing");
		await org.addMember(id, "member", "member");
		const as = async (user: string, method: string, path: string, body?: unknown) => {
			const token = (await theauth.auth.session?.create(user))?.token;
			const res = await theauth.plugins.handleRequest(
				new Request(`http://localhost/auth/org/${id}${path}`, {
					method,
					headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
					...(body !== undefined && { body: JSON.stringify(body) }),
				}),
			);
			return res?.status;
		};
		return { org, id, as };
	}

	it("stops an admin handing out a role with permissions they lack", async () => {
		const { org, id, as } = await build();
		expect(await as("admin", "PATCH", "/members/admin", { role: "billing" })).toBe(403);
		expect(await as("admin", "PATCH", "/members/member", { role: "billing" })).toBe(403);
		expect(await as("admin", "POST", "/invite", { email: "n@example.com", role: "billing" })).toBe(
			403,
		);
		expect((await org.getMember(id, "admin"))?.role).toBe("admin");
	});

	it("stops an admin changing or removing a member who outranks them", async () => {
		const { as } = await build();
		expect(await as("admin", "PATCH", "/members/holder", { role: "member" })).toBe(403);
		expect(await as("admin", "DELETE", "/members/holder")).toBe(403);
	});

	it("keeps ordinary admin and owner work", async () => {
		const { as } = await build();
		expect(await as("admin", "PATCH", "/members/member", { role: "admin" })).toBe(200);
		expect(await as("owner", "PATCH", "/members/holder", { role: "member" })).toBe(200);
	});
});

describe("email verification send route", () => {
	it("only mails the signed-in account's own address", async () => {
		const fx = await sessionFixture(["user"]);
		const sent: string[] = [];
		const verification = createEmailVerificationModule(
			{
				verifyUrl: "https://app.example.com/verify",
				sendVerificationEmail: async (email) => void sent.push(email),
			},
			fx.db,
			createOneTimeTokenModule({}, fx.db),
			{ resolveUser: createRequestUserResolver(fx.db, fx.sessions, null) },
		);
		const call = fx.caller(verification.handleRequest);
		const token = await fx.tokenFor("user");
		const send = (email: string) => call("POST", "/auth/verify-email/send", { email }, token);
		expect((await send("someone-else@example.com"))?.status).toBe(400);
		expect(sent).toEqual([]);
		expect((await send("User@Example.com"))?.status).toBe(204);
		expect(sent).toEqual(["user@example.com"]);
	});
});

describe("headless organization role ranking", () => {
	async function build() {
		const fx = await sessionFixture(["owner", "admin", "holder", "member"]);
		const org = createOrgModule({ defaultRoles: ROLES }, fx.db, {
			resolveUser: createRequestUserResolver(fx.db, fx.sessions, null),
		});
		const { id } = await org.create({ name: "Acme", slug: "acme", ownerId: "owner" });
		await org.addMember(id, "admin", "admin");
		await org.addMember(id, "holder", "billing");
		await org.addMember(id, "member", "member");
		const call = fx.caller(org.handleRequest);
		const as = async (user: string, method: string, path: string, body?: unknown) =>
			(await call(method, `/auth/org/${id}${path}`, body, await fx.tokenFor(user)))?.status;
		return { org, id, as };
	}

	it("stops an admin creating a role that outranks them", async () => {
		const { org, id, as } = await build();
		expect(
			await as("admin", "POST", "/roles", { name: "super", permissions: ["org:delete"] }),
		).toBe(403);
		expect((await org.getRoles(id)).map((r) => r.name)).not.toContain("super");
		expect(await as("admin", "POST", "/roles", { name: "owner", permissions: [] })).toBe(403);
	});

	it("stops an admin handing out or removing a role above them", async () => {
		const { org, id, as } = await build();
		expect(await as("admin", "PATCH", "/members/admin", { role: "billing" })).toBe(403);
		expect(await as("admin", "POST", "/members", { userId: "x", role: "billing" })).toBe(403);
		expect(await as("admin", "POST", "/invite", { email: "n@example.com", role: "billing" })).toBe(
			403,
		);
		expect(await as("admin", "PATCH", "/members/holder", { role: "member" })).toBe(403);
		expect(await as("admin", "DELETE", "/members/holder")).toBe(403);
		expect((await org.getMember(id, "admin"))?.role).toBe("admin");
	});

	it("keeps ordinary admin work", async () => {
		const { as } = await build();
		expect(
			await as("admin", "POST", "/roles", { name: "helper", permissions: ["members:invite"] }),
		).toBe(201);
		expect(await as("admin", "PATCH", "/members/member", { role: "helper" })).toBe(200);
		expect(await as("holder", "DELETE", "/members/holder")).toBe(200);
	});
});
