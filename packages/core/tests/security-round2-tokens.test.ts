import { randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";
import { importJWK, SignJWT } from "jose";
import { describe, expect, it, vi } from "vitest";
import { createCustomSessionModule, customSession } from "../src/auth/custom-session.js";
import { createEphemeralSessionModule } from "../src/auth/ephemeral-sessions.js";
import { createFederationModule } from "../src/auth/federation.js";
import { createJwtSessionModule } from "../src/auth/jwt-session.js";
import { revokeUserMcpAccess } from "../src/auth/user-revocation.js";
import type { Database } from "../src/db/database.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { agents, sessions, users } from "../src/db/schema.js";
import { generateDidKey } from "../src/did/key-method.js";
import { getDidWebUrl } from "../src/did/web-method.js";
import { createSessionRefresher } from "../src/session/refresh.js";
import { createTheAuth } from "../src/theauth.js";
import { createVCIssuer } from "../src/vc/issuer.js";
import { VC_CONTEXT_V2 } from "../src/vc/types.js";
import { createVCVerifier } from "../src/vc/verifier.js";
import { createTestTheAuth } from "./helpers.js";
import { grantHarness } from "./security-round2-grants.js";

const SECRET = "round2-secret-that-is-at-least-32-characters!!";

async function testDb(): Promise<Database> {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	return db;
}

async function addUser(db: Database, id: string = randomUUID()): Promise<string> {
	const now = new Date();
	await db
		.insert(users)
		.values({ id, email: `${id}@example.com`, name: "U", createdAt: now, updatedAt: now });
	return id;
}

async function ban(db: Database, id: string): Promise<void> {
	await db.update(users).set({ banned: 1 }).where(eq(users.id, id));
}

async function party() {
	const keys = await generateDidKey();
	const issuer = createVCIssuer({
		issuerDid: keys.did,
		privateKeyJwk: keys.privateKeyJwk,
		publicKeyJwk: keys.publicKeyJwk,
	});
	return { keys, issuer };
}

async function vpJwt(
	privateKeyJwk: JsonWebKey,
	iss: string,
	holder: string,
	vcs: unknown[],
	extra: { aud?: string; nonce?: string } = {},
): Promise<string> {
	const b = new SignJWT({
		vp: {
			"@context": [VC_CONTEXT_V2],
			type: ["VerifiablePresentation"],
			holder,
			verifiableCredential: vcs,
		},
		...(extra.nonce ? { nonce: extra.nonce } : {}),
	})
		.setProtectedHeader({ alg: "EdDSA" })
		.setIssuer(iss);
	if (extra.aud) b.setAudience(extra.aud);
	return b.sign(await importJWK(privateKeyJwk, "EdDSA"));
}

async function credential(by: Awaited<ReturnType<typeof party>>) {
	const res = await by.issuer.issueAgentCredential({
		agentId: "agent-1",
		permissions: ["admin:*"],
		format: "json-ld",
	});
	if (!res.success) throw new Error("issue failed");
	return res.data.credential;
}

describe("T1 presentation key is not the issuer key", () => {
	it("refuses a credential in another issuer's name signed with the holder key", async () => {
		const holder = await party();
		const forger = createVCIssuer({
			issuerDid: "did:web:trusted.test",
			privateKeyJwk: holder.keys.privateKeyJwk,
			publicKeyJwk: holder.keys.publicKeyJwk,
		});
		const vc = await credential({ keys: holder.keys, issuer: forger });
		const vp = await vpJwt(holder.keys.privateKeyJwk, holder.keys.did, holder.keys.did, [vc]);
		const res = await createVCVerifier().verifyPresentation(vp, holder.keys.publicKeyJwk);
		expect(res.success).toBe(false);
	});

	it("resolves each issuer itself, or takes an explicit issuer key", async () => {
		const issuer = await party();
		const holder = await party();
		const vc = await credential(issuer);
		const vp = await vpJwt(holder.keys.privateKeyJwk, holder.keys.did, holder.keys.did, [vc]);
		const resolver = createVCVerifier({
			resolveDidKey: async (did) => (did === issuer.keys.did ? issuer.keys.publicKeyJwk : null),
		});
		const viaResolver = await resolver.verifyPresentation(vp, holder.keys.publicKeyJwk);
		expect(viaResolver.success).toBe(true);
		const viaKey = await createVCVerifier().verifyPresentation(vp, holder.keys.publicKeyJwk, {
			issuerKeyJwk: issuer.keys.publicKeyJwk,
		});
		expect(viaKey.success).toBe(true);
	});
});

describe("T4 the holder has to be proven", () => {
	it("reports no holder for an unsigned presentation", async () => {
		const p = await party();
		const res = await createVCVerifier().verifyPresentation(
			{
				"@context": [VC_CONTEXT_V2],
				type: ["VerifiablePresentation"],
				holder: p.keys.did,
				verifiableCredential: [await credential(p)],
			},
			p.keys.publicKeyJwk,
		);
		expect(res.success && res.data.holder).toBe(null);
	});

	it("refuses a holder that is not the signer, and a DID the key does not match", async () => {
		const victim = await party();
		const thief = await party();
		const vc = await credential(victim);
		const verifier = createVCVerifier({ resolveDidKey: async () => victim.keys.publicKeyJwk });
		const other = await vpJwt(thief.keys.privateKeyJwk, thief.keys.did, victim.keys.did, [vc]);
		expect((await verifier.verifyPresentation(other, thief.keys.publicKeyJwk)).success).toBe(false);
		const spoof = await vpJwt(thief.keys.privateKeyJwk, victim.keys.did, victim.keys.did, [vc]);
		expect((await verifier.verifyPresentation(spoof, thief.keys.publicKeyJwk)).success).toBe(false);
	});

	it("checks audience and nonce when asked", async () => {
		const p = await party();
		const vc = await credential(p);
		const vp = await vpJwt(p.keys.privateKeyJwk, p.keys.did, p.keys.did, [vc], {
			aud: "https://rs.test",
			nonce: "n1",
		});
		const v = createVCVerifier();
		const key = p.keys.publicKeyJwk;
		const ok = await v.verifyPresentation(vp, key, { audience: "https://rs.test", nonce: "n1" });
		expect(ok.success && ok.data.holder).toBe(p.keys.did);
		expect((await v.verifyPresentation(vp, key, { audience: "https://x.test" })).success).toBe(
			false,
		);
		expect((await v.verifyPresentation(vp, key, { nonce: "n2" })).success).toBe(false);
	});
});

describe("T2 banned users cannot refresh", () => {
	it("refuses refresh and issue after a ban", async () => {
		const db = await testDb();
		const userId = await addUser(db);
		const refresher = createSessionRefresher({ secret: SECRET, db });
		const first = await refresher.issueInitial(userId);
		await ban(db, userId);
		await expect(refresher.refresh(first.refreshToken)).rejects.toMatchObject({
			code: "family_revoked",
		});
		await expect(refresher.issueInitial(userId)).rejects.toMatchObject({ code: "family_revoked" });
	});

	it("revokes refresh families with the other credentials, so unban does not restore them", async () => {
		const db = await testDb();
		const userId = await addUser(db);
		const refresher = createSessionRefresher({ secret: SECRET, db });
		const first = await refresher.issueInitial(userId);
		await revokeUserMcpAccess(db, null, userId, "test");
		await expect(refresher.refresh(first.refreshToken)).rejects.toMatchObject({
			code: "family_revoked",
		});
	});
});

describe("T3 T5 jwt-bearer and client_credentials", () => {
	it("refuses a banned user at jwt-bearer and client_credentials", async () => {
		const auth = await createTheAuth({ database: { provider: "sqlite", url: ":memory:" } });
		const userId = await addUser(auth.db);
		const r = await grantHarness(auth, userId);
		expect((await r.jag()).success).toBe(true);
		expect((await r.cc()).success).toBe(true);
		await ban(auth.db, userId);
		const jag = await r.jag();
		expect(!jag.success && jag.error.code).toBe("INVALID_GRANT");
		const cc = await r.cc();
		expect(cc.success).toBe(false);
	});

	it("treats a resource array in the assertion as a restriction", async () => {
		const auth = await createTheAuth({ database: { provider: "sqlite", url: ":memory:" } });
		const userId = await addUser(auth.db);
		const r = await grantHarness(auth, userId);
		const outside = await r.jag({ claim: [r.resourceA], request: r.resourceB });
		expect(!outside.success && outside.error.code).toBe("INVALID_TARGET");
		expect((await r.jag({ claim: [r.resourceA], request: r.resourceA })).success).toBe(true);
		expect((await r.jag({ claim: [r.resourceB], request: undefined })).success).toBe(true);
		const many = await r.jag({ claim: [r.resourceA, r.resourceB], request: undefined });
		expect(!many.success && many.error.code).toBe("INVALID_TARGET");
		const bad = await r.jag({ claim: 7, request: r.resourceA });
		expect(!bad.success && bad.error.code).toBe("INVALID_TARGET");
	});
});

describe("T6 T7 ephemeral sessions", () => {
	const perms = [{ resource: "tool:browser", actions: ["click"] }];

	/** Delays reads so parallel calls all see the same row, as a networked driver would. */
	function slowSelects(db: Database): Database {
		return new Proxy(db, {
			get(target, prop, receiver) {
				const value = Reflect.get(target, prop, receiver) as unknown;
				if (prop !== "select") return typeof value === "function" ? value.bind(target) : value;
				return (...args: unknown[]) => {
					const builder = (value as (...a: unknown[]) => object).apply(target, args);
					const delay = (q: object): object =>
						new Proxy(q, {
							get(t, p) {
								const v = Reflect.get(t, p) as unknown;
								if (p === "then") {
									return (ok: (x: unknown) => void, no: (e: unknown) => void) =>
										Promise.resolve(t).then((rows) => setTimeout(() => ok(rows), 3), no);
								}
								return typeof v === "function" ? (...a: unknown[]) => delay(v.apply(t, a)) : v;
							},
						});
					return delay(builder);
				};
			},
		});
	}

	it("spends the action budget once under parallel calls and keeps a revoke", async () => {
		const db = await testDb();
		const owner = await addUser(db);
		const mod = createEphemeralSessionModule({ db: slowSelects(db) });
		const made = await mod.createSession({ ownerId: owner, permissions: perms, maxActions: 1 });
		if (!made.success) throw new Error("create failed");
		const results = await Promise.all(
			Array.from({ length: 10 }, () => mod.consumeAction(made.data.token)),
		);
		expect(results.filter((r) => r.success)).toHaveLength(1);

		const second = await mod.createSession({ ownerId: owner, permissions: perms });
		if (!second.success) throw new Error("create failed");
		await Promise.all([
			mod.consumeAction(second.data.token),
			mod.revokeSession(second.data.sessionId),
		]);
		expect((await mod.validateSession(second.data.token)).success).toBe(false);
	});

	it("ends when the agent is revoked", async () => {
		const db = await testDb();
		const owner = await addUser(db);
		const mod = createEphemeralSessionModule({ db });
		const made = await mod.createSession({ ownerId: owner, permissions: perms });
		if (!made.success) throw new Error("create failed");
		await db.update(agents).set({ status: "revoked" }).where(eq(agents.id, made.data.agentId));
		expect((await mod.validateSession(made.data.token)).success).toBe(false);
		expect((await mod.consumeAction(made.data.token)).success).toBe(false);
	});
});

describe("T8 limited and verify-only federation trust", () => {
	async function verifyAt(trustLevel: "limited" | "verify-only", allowedPermissions?: string[]) {
		const { generateKeyPair, exportJWK } = await import("jose");
		const a = await generateKeyPair("EdDSA");
		const b = await generateKeyPair("EdDSA");
		const source = createFederationModule({
			instanceId: "a",
			instanceUrl: "https://a.test",
			signingKey: a.privateKey,
		});
		const target = createFederationModule({
			instanceId: "b",
			instanceUrl: "https://b.test",
			signingKey: b.privateKey,
			trustedInstances: [
				{
					instanceId: "a",
					instanceUrl: "https://a.test",
					publicKey: await exportJWK(a.publicKey),
					trustLevel,
					...(allowedPermissions ? { allowedPermissions } : {}),
				},
			],
		});
		const list = ["files:read", "files:write", "*", "*:*", "files:delete", "files:WRITE", "read:*"];
		const issued = await source.issueFederationToken({
			agentId: "x",
			targetInstance: "b",
			permissions: list,
			delegationScope: ["admin:*", "docs:list"],
		});
		if (!issued.success) throw new Error("issue failed");
		const res = await target.verifyFederationToken(issued.data.token);
		if (!res.success) throw new Error(res.error.message);
		return res.data;
	}

	it("keeps only read permissions", async () => {
		const data = await verifyAt("limited");
		expect(data.permissions).toEqual(["files:read"]);
		expect(data.delegationScope).toEqual(["docs:list"]);
	});

	it("takes an explicit list per instance", async () => {
		const data = await verifyAt("limited", ["files:write", "*"]);
		expect(data.permissions).toEqual(["files:write"]);
	});

	it("empties the delegation scope for verify-only", async () => {
		expect((await verifyAt("verify-only")).delegationScope).toEqual([]);
	});
});

describe("T9 custom session fields belong to their owner", () => {
	async function setup(clientWritable?: string[]) {
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			auth: { session: { secret: SECRET } },
			plugins: [customSession(clientWritable ? { clientWritable } : {})],
		});
		const victim = await addUser(theauth.db);
		const caller = await addUser(theauth.db);
		const insert = async (userId: string) => {
			const id = randomUUID();
			const now = new Date();
			await theauth.db.insert(sessions).values({
				id,
				userId,
				expiresAt: new Date(now.getTime() + 3600_000),
				metadata: { custom: { plan: "free" } },
				createdAt: now,
			});
			return id;
		};
		const victimSession = await insert(victim);
		const ownSession = await insert(caller);
		const created = await theauth.auth.session?.create(caller);
		const headers = {
			Authorization: `Bearer ${created?.token}`,
			"Content-Type": "application/json",
		};
		const call = async (method: string, sessionId: string, fields?: Record<string, unknown>) => {
			const url = "http://localhost/auth/session/fields";
			const res = await theauth.plugins.handleRequest(
				new Request(method === "GET" ? `${url}?sessionId=${sessionId}` : url, {
					method,
					headers,
					...(fields ? { body: JSON.stringify({ sessionId, fields }) } : {}),
				}),
			);
			return res?.status;
		};
		const mod = createCustomSessionModule({}, theauth.db);
		return { call, victimSession, ownSession, mod };
	}

	it("hides another user's session and refuses server fields by default", async () => {
		const s = await setup();
		expect(await s.call("GET", s.victimSession)).toBe(404);
		expect(await s.call("PATCH", s.victimSession, { plan: "pro" })).toBe(404);
		expect(await s.call("PATCH", s.ownSession, { plan: "pro" })).toBe(403);
		expect(await s.mod.getSessionFields(s.ownSession)).toEqual({ plan: "free" });
	});

	it("writes only the allowed keys", async () => {
		const s = await setup(["theme"]);
		expect(await s.call("PATCH", s.ownSession, { theme: "dark" })).toBe(200);
		expect(await s.call("PATCH", s.ownSession, { theme: "a", plan: "pro" })).toBe(403);
		expect(await s.call("PATCH", s.victimSession, { theme: "dark" })).toBe(404);
	});
});

describe("T10 token endpoints never first-fetch a client document", () => {
	it("does not fetch an unknown client id at token, revoke or assertion lookups", async () => {
		const fetchImpl = vi.fn(async () => new Response("{}", { status: 200 }));
		const { makeHarness, tokenRequest } = await import("./mcp-test-harness.js");
		const h = makeHarness({
			consentPage: "https://auth.theauth.test/consent",
			clientIdMetadataDocuments: {
				enabled: true,
				fetchImpl: fetchImpl as unknown as typeof fetch,
				resolver: async () => ["93.184.216.34"],
			},
		});
		const client_id = "https://client.example.com/metadata.json";
		const res = await h.mcp.token(
			tokenRequest({ grant_type: "refresh_token", refresh_token: "x", client_id }),
		);
		expect(!res.success && res.error.code).toBe("INVALID_CLIENT");
		await h.mcp.revoke(
			new Request("https://auth.theauth.test/api/auth/mcp/revoke", {
				method: "POST",
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ token: "x", client_id }),
			}),
		);
		expect(fetchImpl).not.toHaveBeenCalled();
		expect(h.clients.size).toBe(0);
	});
});

describe("T11 DID verification", () => {
	async function setup() {
		const theauth = await createTestTheAuth();
		const agent = await theauth.agent.create({
			ownerId: "user-1",
			name: "did-agent",
			type: "autonomous",
			permissions: [],
		});
		const keys = await theauth.did.generateKey(agent.id);
		return { theauth, agent, keys };
	}

	it("requires iss to match the DID that was looked up", async () => {
		const { theauth, keys } = await setup();
		const jws = await new SignJWT({})
			.setProtectedHeader({ alg: "EdDSA" })
			.setIssuer("did:key:zSomeoneElse")
			.sign(await importJWK(keys.privateKeyJwk, "EdDSA"));
		expect((await theauth.did.verify(jws, keys.did)).valid).toBe(false);
	});

	it("checks the audience", async () => {
		const { theauth, agent, keys } = await setup();
		const jwt = await theauth.did.createPresentation({
			agentId: agent.id,
			privateKeyJwk: keys.privateKeyJwk,
			capabilities: [],
			audience: "https://one.test",
		});
		expect((await theauth.did.verifyPresentation(jwt)).valid).toBe(false);
		expect(
			(await theauth.did.verifyPresentation(jwt, { audience: "https://two.test" })).valid,
		).toBe(false);
		expect(
			(await theauth.did.verifyPresentation(jwt, { audience: "https://one.test" })).valid,
		).toBe(true);
	});

	it("refuses a revoked agent", async () => {
		const { theauth, agent, keys } = await setup();
		const jwt = await theauth.did.createPresentation({
			agentId: agent.id,
			privateKeyJwk: keys.privateKeyJwk,
			capabilities: [],
		});
		const signed = await theauth.did.sign(agent.id, {}, keys.privateKeyJwk);
		expect((await theauth.did.verifyPresentation(jwt)).valid).toBe(true);
		await theauth.agent.revoke(agent.id);
		expect((await theauth.did.verifyPresentation(jwt)).valid).toBe(false);
		expect((await theauth.did.verify(signed.jws, keys.did)).valid).toBe(false);
	});
});

describe("T12 refresh token reuse ends every chain", () => {
	it("stops the other holder of a rotated token, once", async () => {
		const db = await testDb();
		const userId = await addUser(db);
		const mod = createJwtSessionModule({ secret: SECRET }, db);
		const first = await mod.createSession({ id: userId });
		if (!first.success) throw new Error("create failed");
		const thief = await mod.refreshSession(first.data.refreshToken);
		if (!thief.success) throw new Error("refresh failed");
		const victim = await mod.refreshSession(first.data.refreshToken);
		expect(!victim.success && victim.error.code).toBe("REFRESH_TOKEN_USED");
		expect((await mod.refreshSession(thief.data.refreshToken)).success).toBe(false);

		// Replaying a dead token again does not end a later sign-in.
		const later = await mod.createSession({ id: userId });
		if (!later.success) throw new Error("create failed");
		await mod.refreshSession(first.data.refreshToken);
		await mod.refreshSession(thief.data.refreshToken);
		expect((await mod.refreshSession(later.data.refreshToken)).success).toBe(true);
	});

	it("does not treat a signed out token as reuse", async () => {
		const db = await testDb();
		const userId = await addUser(db);
		const mod = createJwtSessionModule({ secret: SECRET }, db);
		const one = await mod.createSession({ id: userId });
		const two = await mod.createSession({ id: userId });
		if (!one.success || !two.success) throw new Error("create failed");
		await mod.revokeSession(one.data.refreshToken);
		await mod.refreshSession(one.data.refreshToken);
		expect((await mod.refreshSession(two.data.refreshToken)).success).toBe(true);
	});
});

describe("T13 credential dates and status", () => {
	it("expires a JWT credential that only has expirationDate, and flags an unchecked status", async () => {
		const p = await party();
		const sign = async (extra: Record<string, unknown>) =>
			new SignJWT({
				vc: {
					"@context": [VC_CONTEXT_V2],
					type: ["VerifiableCredential"],
					issuanceDate: "2020-01-01T00:00:00Z",
					credentialSubject: { id: "x" },
					...extra,
				},
			})
				.setProtectedHeader({ alg: "EdDSA" })
				.setIssuer(p.keys.did)
				.sign(await importJWK(p.keys.privateKeyJwk, "EdDSA"));
		const v = createVCVerifier();
		const old = await sign({ expirationDate: "2021-01-01T00:00:00Z" });
		const expired = await v.verifyCredential(old, p.keys.publicKeyJwk);
		expect(!expired.success && expired.error.code).toBe("VC_EXPIRED");
		const status = await sign({
			credentialStatus: {
				id: "urn:s:1",
				type: "StatusList2021Entry",
				statusPurpose: "revocation",
				statusListIndex: 1,
				statusListCredential: "https://x.test/list",
			},
		});
		const unchecked = await v.verifyCredential(status, p.keys.publicKeyJwk);
		expect(unchecked.success && unchecked.data.revocationUnchecked).toBe(true);
	});
});

describe("T15 did:web host", () => {
	it("refuses a host that decodes to more than a host", () => {
		for (const host of ["a.test%2Fuploads%2Fx", "a.test%3Fq", "u%40a.test", "a.test%23f"]) {
			expect(() => getDidWebUrl(`did:web:${host}`)).toThrow();
		}
		expect(getDidWebUrl("did:web:a.test%3A8443")).toBe("https://a.test:8443/.well-known/did.json");
	});
});
