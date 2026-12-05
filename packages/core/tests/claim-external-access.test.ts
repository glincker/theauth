/** A mailbox claim also ends access that lives in tokens, the vault and the device registry. */
import { eq } from "drizzle-orm";
import { describe, expect, it, vi } from "vitest";
import { claimVerifiedMailbox, contestUnverifiedAccount } from "../src/auth/email-claim.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";
import {
	agents,
	deviceCredentials,
	deviceEnrollments,
	devices,
	oauthAccessTokens,
	oauthClients,
	usernameAccounts,
	users,
} from "../src/db/schema.js";
import { createRevocationBus } from "../src/mcp/revocation-bus.js";
import { vaultConnections, vaultConsents } from "../src/vault/schema.js";

async function plant() {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const now = new Date();
	const later = new Date(Date.now() + 60_000);
	const userId = "squatted";
	const seconds = Math.floor(Date.now() / 1000);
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
	await db.insert(agents).values({
		id: "a",
		ownerId: userId,
		name: "a",
		type: "device",
		tokenHash: "th",
		tokenPrefix: "tp",
		createdAt: now,
		updatedAt: now,
	});
	await db.insert(devices).values({
		id: "d",
		agentId: "a",
		ownerId: userId,
		name: "d",
		status: "active",
		groups: [],
		createdAt: seconds,
		updatedAt: seconds,
	});
	await db.insert(deviceCredentials).values({
		id: "dc",
		deviceId: "d",
		kind: "psk",
		lookup: "l",
		status: "active",
		createdAt: seconds,
	});
	await db.insert(deviceEnrollments).values({
		id: "de",
		kind: "claim",
		tokenHash: "eh",
		ownerId: userId,
		template: { permissions: [], groups: [] },
		maxUses: 1,
		uses: 0,
		expiresAt: seconds + 600,
		createdAt: seconds,
	});
	await db.insert(usernameAccounts).values({
		id: "u",
		userId,
		username: "email:v@example.com",
		passwordHash: "hash",
		createdAt: now,
		updatedAt: now,
	});
	return { db, userId };
}

describe("claim of an unverified account", () => {
	it("deletes MCP tokens and publishes user and agent watermarks", async () => {
		const { db, userId } = await plant();
		const revocations = createRevocationBus();
		const publish = vi.spyOn(revocations, "publish");
		await claimVerifiedMailbox(db, userId, {}, undefined, revocations);
		expect(await db.select().from(oauthAccessTokens)).toHaveLength(0);
		const kinds = publish.mock.calls.map(([event]) => event.kind);
		expect(kinds).toEqual(["sub", "agent"]);
	});

	it("removes vault grants and revokes devices and enrollment codes", async () => {
		const { db, userId } = await plant();
		await claimVerifiedMailbox(db, userId);
		expect(await db.select().from(vaultConnections)).toHaveLength(0);
		expect(await db.select().from(vaultConsents)).toHaveLength(0);
		expect((await db.select().from(devices))[0]?.status).toBe("revoked");
		expect((await db.select().from(deviceCredentials))[0]?.status).toBe("revoked");
		expect((await db.select().from(deviceEnrollments))[0]?.revokedAt).not.toBeNull();
	});

	it("clears a contested account even when credentials are meant to be kept", async () => {
		const { db, userId } = await plant();
		await contestUnverifiedAccount(db, userId, false);
		await claimVerifiedMailbox(db, userId, { keepUnverifiedCredentials: true });
		expect(
			await db.select().from(usernameAccounts).where(eq(usernameAccounts.userId, userId)),
		).toHaveLength(0);
	});

	it("keeps credentials when asked and nothing contested the account", async () => {
		const { db, userId } = await plant();
		await claimVerifiedMailbox(db, userId, { keepUnverifiedCredentials: true });
		expect(await db.select().from(usernameAccounts)).toHaveLength(1);
		expect(await db.select().from(oauthAccessTokens)).toHaveLength(1);
	});
});
