import { randomUUID } from "node:crypto";
import { exportJWK, generateKeyPair, importJWK, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { createFederationModule } from "../src/auth/federation.js";
import { createJwtSessionModule } from "../src/auth/jwt-session.js";
import { createOidcProviderModule } from "../src/auth/oidc-provider.js";
import type { Database } from "../src/db/database.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { jwtRefreshTokens, users } from "../src/db/schema.js";
import { generateDidKey } from "../src/did/key-method.js";
import { createVCIssuer } from "../src/vc/issuer.js";
import { VC_CONTEXT_V2 } from "../src/vc/types.js";
import { createVCVerifier } from "../src/vc/verifier.js";

const SECRET = "round2-secret-that-is-at-least-32-characters!!";
const REDIRECT = "https://app.example.com/callback";
const WEB = "did:web:victim.test";

async function testDb(): Promise<Database> {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	return db;
}

function vpBody(holder: string, vcs: unknown[]) {
	return {
		"@context": [VC_CONTEXT_V2],
		type: ["VerifiablePresentation"],
		holder,
		verifiableCredential: vcs,
	};
}

async function vpJwt(privateKeyJwk: JsonWebKey, iss: string, aud?: string): Promise<string> {
	const b = new SignJWT({ vp: vpBody(iss, [await credential()]) })
		.setProtectedHeader({ alg: "EdDSA" })
		.setIssuer(iss);
	if (aud) b.setAudience(aud);
	return b.sign(await importJWK(privateKeyJwk, "EdDSA"));
}

async function vpObject(privateKeyJwk: JsonWebKey, holder: string) {
	const body = vpBody(holder, [await credential()]);
	const { CompactSign } = await import("jose");
	const jws = await new CompactSign(new TextEncoder().encode(JSON.stringify(body)))
		.setProtectedHeader({ alg: "EdDSA" })
		.sign(await importJWK(privateKeyJwk, "EdDSA"));
	return {
		...body,
		proof: {
			type: "JsonWebSignature2020",
			created: new Date().toISOString(),
			verificationMethod: `${holder}#k`,
			proofPurpose: "authentication",
			jws,
		},
	};
}

/** A credential that verifies without a resolver, so only the presentation is under test. */
const org = generateDidKey();

async function credential() {
	const p = await org;
	const issuer = createVCIssuer({
		issuerDid: p.did,
		privateKeyJwk: p.privateKeyJwk,
		publicKeyJwk: p.publicKeyJwk,
	});
	const issued = await issuer.issueAgentCredential({
		agentId: "a",
		permissions: [],
		format: "json-ld",
	});
	if (!issued.success) throw new Error("issue failed");
	return issued.data.credential;
}

describe("M1 caller key for a DID that is not did:key", () => {
	const trusted = async () => ({ issuerKeyJwk: (await org).publicKeyJwk });
	it("must match the resolved key, else the presentation is refused", async () => {
		const victim = await generateDidKey();
		const thief = await generateDidKey();
		const v = createVCVerifier({ resolveDidKey: async () => victim.publicKeyJwk });
		for (const vp of [
			await vpJwt(thief.privateKeyJwk, WEB),
			await vpObject(thief.privateKeyJwk, WEB),
		]) {
			const res = await v.verifyPresentation(vp, thief.publicKeyJwk, await trusted());
			expect(!res.success && res.error.code).toBe("VC_HOLDER_MISMATCH");
		}
		const own = await v.verifyPresentation(
			await vpJwt(victim.privateKeyJwk, WEB),
			victim.publicKeyJwk,
			await trusted(),
		);
		expect(own.success && own.data.holder).toBe(WEB);
	});

	it("leaves the holder unproven when the DID cannot be resolved", async () => {
		const thief = await generateDidKey();
		for (const v of [createVCVerifier(), createVCVerifier({ resolveDidKey: async () => null })]) {
			for (const vp of [
				await vpJwt(thief.privateKeyJwk, WEB),
				await vpObject(thief.privateKeyJwk, WEB),
			]) {
				const res = await v.verifyPresentation(vp, thief.publicKeyJwk, await trusted());
				expect(res.success && res.data.holder).toBe(null);
			}
		}
	});
});

describe("L3 L4 L5 credential and presentation checks", () => {
	it("refuses a JWT presentation with aud when no audience is given", async () => {
		const p = await generateDidKey();
		const res = await createVCVerifier().verifyPresentation(
			await vpJwt(p.privateKeyJwk, p.did, "https://rs.test"),
			p.publicKeyJwk,
		);
		expect(!res.success && res.error.code).toBe("VC_AUDIENCE_MISMATCH");
	});

	it("treats an unparseable expirationDate as expired", async () => {
		const p = await generateDidKey();
		const key = await importJWK(p.privateKeyJwk, "EdDSA");
		for (const expirationDate of ["never", ""]) {
			const body = {
				"@context": [VC_CONTEXT_V2],
				type: ["VerifiableCredential"],
				issuer: p.did,
				issuanceDate: new Date().toISOString(),
				expirationDate,
				credentialSubject: { id: "x" },
			};
			const { CompactSign } = await import("jose");
			const jws = await new CompactSign(new TextEncoder().encode(JSON.stringify(body)))
				.setProtectedHeader({ alg: "EdDSA" })
				.sign(key);
			const res = await createVCVerifier().verifyCredential(
				{
					...body,
					proof: {
						type: "JsonWebSignature2020",
						created: body.issuanceDate,
						verificationMethod: `${p.did}#k`,
						proofPurpose: "assertionMethod",
						jws,
					},
				},
				p.publicKeyJwk,
			);
			expect(!res.success && res.error.code).toBe("VC_EXPIRED");
		}
	});

	it("refuses a key that does not belong to a did:key issuer", async () => {
		const named = await generateDidKey();
		const forger = await generateDidKey();
		const issuer = createVCIssuer({
			issuerDid: named.did,
			privateKeyJwk: forger.privateKeyJwk,
			publicKeyJwk: forger.publicKeyJwk,
		});
		const issued = await issuer.issueAgentCredential({
			agentId: "a",
			permissions: [],
			format: "json-ld",
		});
		if (!issued.success) throw new Error("issue failed");
		const v = createVCVerifier();
		const direct = await v.verifyCredential(issued.data.credential, forger.publicKeyJwk);
		expect(!direct.success && direct.error.code).toBe("VC_KEY_MISMATCH");
		const vp = vpBody(forger.did, [issued.data.credential]);
		const viaVp = await v.verifyPresentation(vp, undefined, {
			issuerKeyJwk: forger.publicKeyJwk,
		});
		expect(viaVp.success).toBe(false);
	});
});

describe("M2 limited trust read verbs", () => {
	it("takes a leading verb only as read in a two part permission", async () => {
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
					trustLevel: "limited",
				},
			],
		});
		const issued = await source.issueFederationToken({
			agentId: "x",
			targetInstance: "b",
			permissions: [
				"list:invoices:pay",
				"get:keys:rotate",
				"view:pay",
				"search:x",
				"read:x:pay",
				"read:files",
				"files:read",
				"a:b:list",
			],
		});
		if (!issued.success) throw new Error("issue failed");
		const res = await target.verifyFederationToken(issued.data.token);
		expect(res.success && res.data.permissions).toEqual(["read:files", "files:read", "a:b:list"]);
	});
});

describe("M3 an old rotated token ends sessions once", () => {
	async function setup() {
		const db = await testDb();
		const userId = randomUUID();
		const now = new Date();
		await db
			.insert(users)
			.values({ id: userId, email: "u@example.com", name: "U", createdAt: now, updatedAt: now });
		const mod = createJwtSessionModule({ secret: SECRET }, db);
		const login = async () => {
			const res = await mod.createSession({ id: userId });
			if (!res.success) throw new Error("create failed");
			return res.data.refreshToken;
		};
		const rotate = async (token: string) => {
			const res = await mod.refreshSession(token);
			if (!res.success) throw new Error(res.error.code);
			return res.data.refreshToken;
		};
		return { db, mod, login, rotate };
	}

	it("does not end a later sign-in when another old token is replayed", async () => {
		const s = await setup();
		const t1 = await s.login();
		const t2 = await s.rotate(t1);
		const t3 = await s.rotate(t2);
		await s.mod.refreshSession(t1);
		expect((await s.mod.refreshSession(t3)).success).toBe(false);
		const later = await s.login();
		await s.mod.refreshSession(t2);
		expect((await s.mod.refreshSession(later)).success).toBe(true);
	});

	it("ignores a rotated token that has expired", async () => {
		const s = await setup();
		const t1 = await s.login();
		await s.rotate(t1);
		await s.db.update(jwtRefreshTokens).set({ expiresAt: new Date(1000) });
		const later = await s.login();
		await s.mod.refreshSession(t1);
		expect((await s.mod.refreshSession(later)).success).toBe(true);
	});
});

describe("L2 authorization code replay", () => {
	async function setup(onClaims: () => Promise<void> = async () => {}) {
		const db = await testDb();
		const pair = await generateKeyPair("RS256", { extractable: true });
		const mod = createOidcProviderModule(
			{
				requireConsent: false,
				issuer: "https://auth.test.com",
				signingKey: pair.privateKey as CryptoKey,
			},
			db,
			async (userId) => {
				await onClaims();
				return { sub: userId };
			},
		);
		const register = async () => {
			const reg = await mod.registerClient({ clientName: "App", redirectUris: [REDIRECT] });
			if (!reg.success) throw new Error("register failed");
			return {
				clientId: reg.data.clientId,
				clientSecret: reg.data.clientSecret ?? undefined,
			};
		};
		const client = await register();
		const auth = await mod.authorize({
			clientId: client.clientId,
			redirectUri: REDIRECT,
			responseType: "code",
			scope: "openid",
			state: "s",
			userId: "user-1",
		});
		if (!auth.success) throw new Error("authorize failed");
		const exchange = (by = client) =>
			mod.exchangeToken({
				grantType: "authorization_code",
				code: auth.data.code,
				redirectUri: REDIRECT,
				...by,
			});
		return { mod, client, register, exchange };
	}

	it("does not let another client spend the code", async () => {
		const s = await setup();
		const other = await s.exchange(await s.register());
		expect(!other.success && other.error.code).toBe("CLIENT_MISMATCH");
		expect((await s.exchange()).success).toBe(true);
	});

	it("ends the winner's refresh token when a replay lands before it is stored", async () => {
		let replay: (() => Promise<unknown>) | null = null;
		const s = await setup(async () => {
			const run = replay;
			replay = null;
			await run?.();
		});
		replay = () => s.exchange();
		const first = await s.exchange();
		if (!first.success) throw new Error(first.error.code);
		const after = await s.mod.exchangeToken({
			grantType: "refresh_token",
			refreshToken: first.data.refreshToken,
			...s.client,
		});
		expect(after.success).toBe(false);
	});
});
