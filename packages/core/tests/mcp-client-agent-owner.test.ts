/** A client an admin bound to an agent can only be authorized by that agent's owner (decision code owner_mismatch). */
import { eq } from "drizzle-orm";
import { SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { oauthAuthorizationCodes } from "../src/db/schema.js";
import { createMcpModule } from "../src/mcp/server.js";
import type { McpAuthModule } from "../src/mcp/types.js";
import { computeS256Challenge, generateSecureToken } from "../src/mcp/utils.js";
import { bootDb, mcpConfig } from "./mcp-db-harness.js";
import {
	BASE_URL,
	basicAuth,
	decodePayload,
	ISSUER,
	newKeys,
	REDIRECT,
	RESOURCE,
	tokenRequest,
} from "./mcp-test-harness.js";

const SECRET = "client-secret";
const PERMS = [{ resource: "mcp:tools:*", actions: ["read"] }];

async function world() {
	const d = await bootDb();
	const other = await d.auth.user.create({ email: "other@example.com" });
	const agent = await d.auth.agent.create({
		ownerId: d.userId,
		name: "bound",
		type: "autonomous",
		permissions: PERMS,
	});
	const config = {
		preRegisteredClients: [
			{
				clientId: "bound-client",
				clientSecret: SECRET,
				redirectUris: [REDIRECT],
				scope: "mcp:read",
				grantTypes: ["authorization_code"],
				agentId: agent.id,
			},
		],
	};
	const as = (userId: string): McpAuthModule =>
		createMcpModule({ auth: d.auth, config: mcpConfig(config), resolveUserId: async () => userId });
	await new Promise((r) => setTimeout(r, 30));
	return { d, otherId: other.id, as };
}

async function authorize(mcp: McpAuthModule, scope = "mcp:read") {
	const verifier = generateSecureToken(43);
	const url = new URL(`${BASE_URL}/mcp/authorize`);
	const params = {
		response_type: "code",
		client_id: "bound-client",
		redirect_uri: REDIRECT,
		scope,
		code_challenge: await computeS256Challenge(verifier),
		code_challenge_method: "S256",
		resource: RESOURCE,
	};
	for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
	return { verifier, result: await mcp.authorize(new Request(url)) };
}

function redeem(mcp: McpAuthModule, code: string, verifier: string) {
	return mcp.token(
		tokenRequest(
			{
				grant_type: "authorization_code",
				code,
				redirect_uri: REDIRECT,
				client_id: "bound-client",
				code_verifier: verifier,
				resource: RESOURCE,
			},
			basicAuth("bound-client", SECRET),
		),
	);
}

describe("authorization code grant and a client bound to another user's agent", () => {
	it("lets the agent's owner authorize and redeem", async () => {
		const w = await world();
		const mcp = w.as(w.d.userId);
		const { result, verifier } = await authorize(mcp);
		expect(result.success).toBe(true);
		if (!result.success) return;
		const code = new URL(result.data.redirectUri).searchParams.get("code") ?? "";
		expect((await redeem(mcp, code, verifier)).success).toBe(true);
	});

	it("refuses another user at the authorization endpoint and issues no code", async () => {
		const w = await world();
		const { result } = await authorize(w.as(w.otherId));
		expect(result.success).toBe(false);
		if (result.success) return;
		expect(result.error.code).toBe("ACCESS_DENIED");
		expect(result.error.details?.decisionCode).toBe("owner_mismatch");
		expect(await w.d.auth.db.select().from(oauthAuthorizationCodes)).toHaveLength(0);
	});

	it("refuses at the token endpoint when a code names a user who does not own the agent", async () => {
		const w = await world();
		const mcp = w.as(w.d.userId);
		const { result, verifier } = await authorize(mcp);
		if (!result.success) throw new Error(result.error.message);
		const code = new URL(result.data.redirectUri).searchParams.get("code") ?? "";
		await w.d.auth.db
			.update(oauthAuthorizationCodes)
			.set({ userId: w.otherId })
			.where(eq(oauthAuthorizationCodes.code, code));
		const redeemed = await redeem(mcp, code, verifier);
		expect(redeemed.success).toBe(false);
		if (redeemed.success) return;
		expect(redeemed.error.code).toBe("INVALID_GRANT");
		expect(redeemed.error.details?.decisionCode).toBe("owner_mismatch");
	});
});

describe("other grants for a client bound to another user's agent", () => {
	async function boundWorld() {
		const d = await bootDb();
		const other = await d.auth.user.create({ email: "other@example.com" });
		const agentOf = (ownerId: string) =>
			d.auth.agent.create({ ownerId, name: "bound", type: "autonomous", permissions: PERMS });
		return { d, otherId: other.id, agentOf };
	}

	it("refuses a refresh once the client is bound to an agent of another user", async () => {
		const { d, otherId, agentOf } = await boundWorld();
		const mcp = createMcpModule({
			auth: d.auth,
			config: mcpConfig({
				preRegisteredClients: [
					{ clientId: "bound-client", clientSecret: SECRET, redirectUris: [REDIRECT] },
				],
			}),
			resolveUserId: async () => d.userId,
		});
		const { result, verifier } = await authorize(mcp, "mcp:read offline_access");
		if (!result.success) throw new Error(result.error.message);
		const code = new URL(result.data.redirectUri).searchParams.get("code") ?? "";
		const first = await redeem(mcp, code, verifier);
		if (!first.success) throw new Error(first.error.message);
		const refresh = () =>
			mcp.token(
				tokenRequest(
					{
						grant_type: "refresh_token",
						refresh_token: first.data.refresh_token ?? "",
						client_id: "bound-client",
					},
					basicAuth("bound-client", SECRET),
				),
			);
		await mcp.clients.bindAgent("bound-client", (await agentOf(otherId)).id);
		const refused = await refresh();
		expect(refused.success).toBe(false);
		if (refused.success) return;
		expect(refused.error.code).toBe("INVALID_GRANT");
		expect(refused.error.details?.decisionCode).toBe("owner_mismatch");
		// The refusal did not spend the refresh token.
		await mcp.clients.bindAgent("bound-client", (await agentOf(d.userId)).id);
		expect((await refresh()).success).toBe(true);
	});

	it("refuses a jwt-bearer assertion for a user who does not own the agent", async () => {
		const { d, otherId, agentOf } = await boundWorld();
		const grant = "urn:ietf:params:oauth:grant-type:jwt-bearer";
		const keys = await newKeys();
		const agent = await agentOf(d.userId);
		const mcp = createMcpModule({
			auth: d.auth,
			config: mcpConfig({
				preRegisteredClients: [
					{
						clientId: "bound-client",
						clientSecret: SECRET,
						redirectUris: [REDIRECT],
						grantTypes: [grant],
						agentId: agent.id,
					},
				],
				jwtBearer: {
					enabled: true,
					trustedIssuers: [{ issuer: "https://idp.example.com", jwks: { keys: [keys.jwk] } }],
					mapSubject: async ({ subject }) => subject,
				},
			}),
			resolveUserId: async () => null,
		});
		const redeemFor = async (sub: string) => {
			const assertion = await new SignJWT({ client_id: "bound-client", scope: "mcp:read" })
				.setProtectedHeader({ alg: "ES256", typ: "oauth-id-jag+jwt", kid: "k1" })
				.setIssuer("https://idp.example.com")
				.setSubject(sub)
				.setAudience(ISSUER)
				.setJti(crypto.randomUUID())
				.setIssuedAt()
				.setExpirationTime("1m")
				.sign(keys.privateKey);
			return mcp.token(
				tokenRequest(
					{ grant_type: grant, assertion, resource: RESOURCE },
					basicAuth("bound-client", SECRET),
				),
			);
		};
		const owner = await redeemFor(d.userId);
		if (!owner.success) throw new Error(owner.error.message);
		expect(decodePayload(owner.data.access_token).agent_id).toBe(agent.id);
		const refused = await redeemFor(otherId);
		expect(refused.success).toBe(false);
		if (refused.success) return;
		expect(refused.error.code).toBe("INVALID_GRANT");
		expect(refused.error.details?.decisionCode).toBe("owner_mismatch");
	});
});
