/** A relation-conditional permission stays conditional wherever it is stored or used. */
import { describe, expect, it, vi } from "vitest";
import { createEphemeralSessionModule } from "../src/auth/ephemeral-sessions.js";
import { createReBACModule } from "../src/auth/rebac.js";
import { createTables } from "../src/db/migrations.js";
import { organizations, orgMembers, orgRoles } from "../src/db/schema.js";
import { signDeviceBundle } from "../src/device/bundle.js";
import { PermissionSchema } from "../src/http/schemas.js";
import type { Permission } from "../src/types.js";
import { delegateTo, makeTheAuth, newAgent } from "./hook-test-utils.js";

vi.setConfig({ testTimeout: 60_000 });

const GATED: Permission = { resource: "doc:1", actions: ["read"], relation: "viewer" };
const call = { action: "read", resource: "doc:1" };

describe("permission relation", () => {
	it("is kept on create, get, list, update and token resolution", async () => {
		const theauth = await makeTheAuth({});
		const agent = await newAgent(theauth, "a", [GATED]);
		expect((await theauth.agent.get(agent.id))?.permissions[0]?.relation).toBe("viewer");
		expect((await theauth.agent.list({ userId: "user-1" }))[0]?.permissions[0]?.relation).toBe(
			"viewer",
		);
		const updated = await theauth.agent.update(agent.id, {
			permissions: [{ ...GATED, relation: "editor" }],
		});
		expect(updated.permissions[0]?.relation).toBe("editor");
		expect((await theauth.authorizeByToken(agent.token, call)).allowed).toBe(false);
	});

	it("is kept for an ephemeral session agent", async () => {
		const theauth = await makeTheAuth({});
		const sessions = createEphemeralSessionModule({ db: theauth.db });
		const result = await sessions.createSession({ ownerId: "user-1", permissions: [GATED] });
		if (!result.success) throw new Error(result.error.message);
		const agent = await theauth.agent.get(result.data.agentId);
		expect(agent?.permissions[0]?.relation).toBe("viewer");
	});

	it("is accepted by the request schema", () => {
		expect(PermissionSchema.parse(GATED).relation).toBe("viewer");
	});

	it("is denied by authorize, which cannot evaluate it", async () => {
		const theauth = await makeTheAuth({});
		const agent = await newAgent(theauth, "a", [GATED]);
		expect((await theauth.authorize(agent.id, call)).allowed).toBe(false);
		const policy = await theauth.policy.evaluate({ subject: { agentId: agent.id }, ...call });
		expect(policy.allowed).toBe(false);
	});

	it("does not stop an unconditional rule from granting", async () => {
		const theauth = await makeTheAuth({});
		const agent = await newAgent(theauth, "a", [GATED, { resource: "doc:*", actions: ["read"] }]);
		expect((await theauth.authorize(agent.id, call)).allowed).toBe(true);
	});

	it("does not let a later rule skip the constraints of a relation rule", async () => {
		const theauth = await makeTheAuth({});
		const agent = await newAgent(theauth, "a", [
			{ ...GATED, constraints: { requireApproval: true } },
			{ resource: "doc:*", actions: ["read"] },
		]);
		expect((await theauth.authorize(agent.id, call)).allowed).toBe(false);
	});

	it("cannot be delegated, even to a delegate that has the relationship itself", async () => {
		const theauth = await makeTheAuth({});
		const parent = await newAgent(theauth, "parent", [GATED]);
		const child = await newAgent(theauth, "child", []);
		const rebac = createReBACModule({}, theauth.db);
		await createTables(theauth.db, "sqlite");
		await rebac.createResource({ id: "1", type: "doc" });
		await rebac.addRelationship({
			subjectType: "agent",
			subjectId: child.id,
			relation: "viewer",
			objectType: "doc",
			objectId: "1",
		});
		const plain = { resource: "doc:1", actions: ["read"] };
		for (const requested of [plain, GATED, { ...plain, relation: "owner" }]) {
			await expect(delegateTo(theauth, parent.id, child.id, [requested])).rejects.toMatchObject({
				code: "DELEGATION_PERMISSION_SUBSET",
			});
		}
		const policy = await theauth.policy.evaluate({ subject: { agentId: child.id }, ...call });
		expect(policy.allowed).toBe(false);
	});

	it("may be added by a delegation from an unconditional rule", async () => {
		const theauth = await makeTheAuth({});
		const parent = await newAgent(theauth, "parent", [{ resource: "doc:1", actions: ["read"] }]);
		const child = await newAgent(theauth, "child", []);
		const chain = await delegateTo(theauth, parent.id, child.id, [GATED]);
		expect(chain.permissions[0]?.relation).toBe("viewer");
		expect((await theauth.authorize(child.id, call)).allowed).toBe(false);
	});

	it("is left out of offline device bundles", async () => {
		const keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
			"sign",
		])) as CryptoKeyPair;
		const { claims } = await signDeviceBundle({
			issuer: "i",
			deviceId: "d",
			ownerId: "user-1",
			groups: [],
			permissions: [GATED],
			ttlSeconds: 60,
			signing: {
				alg: "ES256",
				kid: "k",
				privateKey: await crypto.subtle.exportKey("jwk", keys.privateKey),
			},
		});
		expect(claims.perms).toEqual([]);
	});
});

describe("policy cache subjects", () => {
	async function setup() {
		const theauth = await makeTheAuth({});
		await createTables(theauth.db, "sqlite");
		const agent = await newAgent(theauth, "a", []);
		const at = new Date();
		await theauth.db
			.insert(organizations)
			.values({ id: "org", name: "o", slug: "o", ownerId: "user-1", createdAt: at, updatedAt: at });
		await theauth.db
			.insert(orgRoles)
			.values({ id: "r", orgId: "org", name: "reader", permissions: ["doc:1:read"] });
		await theauth.db
			.insert(orgMembers)
			.values({ id: "m", orgId: "org", userId: "user-1", role: "reader", joinedAt: at });
		const evaluate = (userId: string) =>
			theauth.policy.evaluate({ subject: { agentId: agent.id, userId }, ...call });
		return { theauth, agent, evaluate };
	}

	it("does not serve one user's permit to another user of the same agent", async () => {
		const { evaluate } = await setup();
		expect((await evaluate("user-1")).allowed).toBe(true);
		expect((await evaluate("user-2")).allowed).toBe(false);
	});

	it.each(["agentId", "userId"] as const)("can be invalidated by %s", async (by) => {
		const { theauth, agent, evaluate } = await setup();
		await evaluate("user-1");
		await theauth.db.delete(orgMembers);
		theauth.policy.invalidate(by === "agentId" ? { agentId: agent.id } : { userId: "user-1" });
		expect((await evaluate("user-1")).allowed).toBe(false);
	});
});
