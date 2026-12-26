import { SignJWT } from "jose";
import { createTables } from "../src/db/migrations.js";
import { createMcpModule } from "../src/mcp/server.js";
import type { TheAuth } from "../src/theauth.js";
import {
	BASE_URL,
	basicAuth,
	ISSUER,
	newKeys,
	RESOURCE,
	RESOURCE_B,
	SECRET,
	tokenRequest,
} from "./mcp-test-harness.js";

const JB = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const IDP = "https://idp.corp.example.com";

/** A database backed MCP module with one client for jwt-bearer and client_credentials. */
export async function grantHarness(auth: TheAuth, userId: string) {
	await createTables(auth.db, "sqlite");
	const keys = await newKeys();
	const mcp = createMcpModule({
		auth,
		config: {
			enabled: true,
			issuer: ISSUER,
			baseUrl: BASE_URL,
			signingSecret: SECRET,
			resource: RESOURCE,
			scopes: ["openid", "mcp:read"],
			allowedResources: [RESOURCE, RESOURCE_B],
			jwtBearer: {
				enabled: true,
				trustedIssuers: [{ issuer: IDP, jwks: { keys: [keys.jwk] } }],
				mapSubject: async () => userId,
			},
			clientCredentials: {
				enabled: true,
				resolvePrincipal: async () => ({ subject: userId, scopes: ["mcp:read"] }),
			},
			preRegisteredClients: [
				{
					clientId: "agent",
					clientSecret: "as",
					redirectUris: ["https://app.theauth.test/callback"],
					grantTypes: [JB, "client_credentials"],
				},
			],
		},
		resolveUserId: async () => userId,
	});

	async function jag(opts: { claim?: unknown; request?: string | undefined } = {}) {
		const now = Math.floor(Date.now() / 1000);
		const request = "request" in opts ? opts.request : RESOURCE;
		const assertion = await new SignJWT({
			client_id: "agent",
			jti: crypto.randomUUID(),
			scope: "mcp:read",
			...(opts.claim !== undefined ? { resource: opts.claim } : {}),
		})
			.setProtectedHeader({ alg: "ES256", typ: "oauth-id-jag+jwt", kid: "k1" })
			.setIssuer(IDP)
			.setSubject("alice")
			.setAudience(ISSUER)
			.setIssuedAt(now)
			.setExpirationTime(now + 60)
			.sign(keys.privateKey);
		return mcp.token(
			tokenRequest(
				{ grant_type: JB, assertion, ...(request ? { resource: request } : {}) },
				basicAuth("agent", "as"),
			),
		);
	}

	const cc = () =>
		mcp.token(
			tokenRequest(
				{ grant_type: "client_credentials", resource: RESOURCE },
				basicAuth("agent", "as"),
			),
		);

	return { jag, cc, resourceA: RESOURCE, resourceB: RESOURCE_B };
}
