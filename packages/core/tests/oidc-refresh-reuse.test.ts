/**
 * RFC 9700 section 4.14.2: presenting a rotated refresh token again is treated as theft, so the
 * tokens issued after it stop working too. The 1.x schema has no family id column, so the family
 * is every refresh token of the same user and client.
 */
import * as jose from "jose";
import { describe, expect, it } from "vitest";
import { createOidcProviderModule } from "../src/auth/oidc-provider.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { users } from "../src/db/schema.js";

async function setup() {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const now = new Date();
	await db
		.insert(users)
		.values({ id: "u1", email: "u1@example.com", createdAt: now, updatedAt: now });
	const { privateKey } = await jose.generateKeyPair("RS256", { extractable: true });
	const mod = createOidcProviderModule(
		{ issuer: "https://auth.test.com", signingKey: privateKey as CryptoKey },
		db,
		async (userId) => ({ sub: userId }),
	);
	const client = await mod.registerClient({
		clientName: "App",
		redirectUris: ["https://app.example.com/callback"],
	});
	if (!client.success) throw new Error("registerClient failed");
	const login = async () => {
		const authorized = await mod.authorize({
			clientId: client.data.clientId,
			redirectUri: "https://app.example.com/callback",
			responseType: "code",
			scope: "openid",
			userId: "u1",
		});
		if (!authorized.success) throw new Error("authorize failed");
		const tokens = await mod.exchangeToken({
			grantType: "authorization_code",
			code: authorized.data.code,
			redirectUri: "https://app.example.com/callback",
			clientId: client.data.clientId,
			clientSecret: client.data.clientSecret ?? undefined,
		});
		if (!tokens.success) throw new Error("exchange failed");
		return tokens.data.refreshToken;
	};
	const refresh = (refreshToken: string) =>
		mod.exchangeToken({
			grantType: "refresh_token",
			refreshToken,
			clientId: client.data.clientId,
			clientSecret: client.data.clientSecret ?? undefined,
		});
	return { login, refresh };
}

describe("OIDC refresh token reuse", () => {
	it("revokes the newest token when a rotated token is replayed", async () => {
		const { login, refresh } = await setup();
		const t0 = await login();
		const r1 = await refresh(t0);
		if (!r1.success) throw new Error("first refresh failed");
		const replay = await refresh(t0);
		expect(replay.success).toBe(false);
		const newest = await refresh(r1.data.refreshToken);
		expect(newest.success).toBe(false);
		if (!newest.success) expect(newest.error.code).toBe("REFRESH_TOKEN_REVOKED");
	});

	it("keeps a valid token working when nothing was replayed", async () => {
		const { login, refresh } = await setup();
		const t0 = await login();
		const r1 = await refresh(t0);
		if (!r1.success) throw new Error("first refresh failed");
		expect((await refresh(r1.data.refreshToken)).success).toBe(true);
	});
});
