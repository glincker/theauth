/** A mailbox claim also ends access that lives in OAuth tokens and the vault. */
import { describe, expect, it } from "vitest";
import { claimVerifiedMailbox } from "../src/auth/email-claim.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import { oauthAccessTokens, oauthClients, users } from "../src/db/schema.js";
import { vaultConnections, vaultConsents } from "../src/vault/schema.js";

async function plant() {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const now = new Date();
	const later = new Date(Date.now() + 60_000);
	const userId = "squatted";
	await db
		.insert(users)
		.values({ id: userId, email: "v@example.com", createdAt: now, updatedAt: now });
	await db.insert(oauthClients).values({
		id: "c",
		clientId: "client",
		redirectUris: ["https://app.example.com/cb"],
		grantTypes: ["authorization_code"],
		responseTypes: ["code"],
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(oauthAccessTokens).values({
		id: "t",
		accessToken: "access",
		refreshToken: "refresh",
		clientId: "client",
		userId,
		scopes: "mcp",
		accessTokenExpiresAt: later,
		createdAt: now,
	});
	await db.insert(vaultConnections).values({
		id: "vc",
		userId,
		provider: "github",
		providerAccountId: "acct",
		accessTokenEnc: "enc",
		keyId: "k1",
		scopes: [],
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(vaultConsents).values({
		id: "vs",
		userId,
		agentId: "a",
		provider: "github",
		scopes: [],
		createdAt: now,
	});
	return { db, userId };
}

describe("claim of an unverified account", () => {
	it("deletes stored OAuth access and refresh tokens", async () => {
		const { db, userId } = await plant();
		await claimVerifiedMailbox(db, userId, { clearUnverifiedCredentials: true });
		expect(await db.select().from(oauthAccessTokens)).toHaveLength(0);
	});

	it("removes vault connections and consents", async () => {
		const { db, userId } = await plant();
		await claimVerifiedMailbox(db, userId, { clearUnverifiedCredentials: true });
		expect(await db.select().from(vaultConnections)).toHaveLength(0);
		expect(await db.select().from(vaultConsents)).toHaveLength(0);
	});
});
