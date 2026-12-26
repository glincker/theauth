import { eq } from "drizzle-orm";
import type { Database } from "../db/database.js";
import {
	agents,
	oidcAuthCodes,
	oidcRefreshTokens,
	refreshTokenFamilies,
	users,
} from "../db/schema.js";
import type { RevocationBus } from "../mcp/revocation-bus.js";
import { revocationRowExpiry } from "../mcp/revocation-bus.js";

/** An agent whose authority was ended together with its owner. */
export interface RevokedOwnedAgent {
	id: string;
	expiresAt: Date | null;
}

/** Marks every agent owned by `userId` revoked and returns them, so their `agent` rows can be pushed. */
export async function revokeOwnedAgents(
	db: Database,
	userId: string,
): Promise<RevokedOwnedAgent[]> {
	const owned = await db
		.select({ id: agents.id, expiresAt: agents.expiresAt })
		.from(agents)
		.where(eq(agents.ownerId, userId));
	if (owned.length === 0) return [];
	await db
		.update(agents)
		.set({ status: "revoked", updatedAt: new Date() })
		.where(eq(agents.ownerId, userId));
	return owned.map((a) => ({ id: a.id, expiresAt: a.expiresAt ?? null }));
}

/**
 * Pushes a `sub` watermark for the user and an `agent` row per owned agent through the shared revocation bus, so MCP access and refresh tokens die on every instance.
 * Never throws: the bus reports its own failures and the database change is already made.
 * The `sub` row is a watermark (tokens issued at or before it die), so a later unban does not bring old tokens back.
 */
export async function publishUserRevocation(
	bus: RevocationBus | null | undefined,
	userId: string,
	ownedAgents: RevokedOwnedAgent[],
	reason: string,
): Promise<void> {
	if (!bus) return;
	const now = new Date();
	try {
		await bus.publish({ kind: "sub", ids: [userId], revokedAt: now, reason, userId }, [
			{ kind: "sub", id: userId, expiresAt: revocationRowExpiry(undefined, now), reason },
		]);
	} catch {
		// The bus reports its own failures.
	}
	if (ownedAgents.length === 0) return;
	try {
		await bus.publish(
			{
				kind: "agent",
				ids: ownedAgents.map((a) => a.id),
				revokedAt: now,
				reason,
				userId,
				sourceId: userId,
			},
			ownedAgents.map((a) => ({
				kind: "agent" as const,
				id: a.id,
				expiresAt: revocationRowExpiry(a.expiresAt, now),
				reason,
				sourceId: userId,
			})),
		);
	} catch {
		// The bus reports its own failures.
	}
}

/** True for the "table was never created" error of any dialect, which means the OIDC provider is off. */
function isMissingTable(error: unknown): boolean {
	for (let e: unknown = error, depth = 0; e && depth < 4; depth++) {
		const err = e as { message?: unknown; code?: unknown; errno?: unknown; cause?: unknown };
		const message = typeof err.message === "string" ? err.message : "";
		if (
			/no such table|relation ".*" does not exist|table '.*' doesn't exist/i.test(message) ||
			err.code === "42P01" ||
			err.errno === 1146
		) {
			return true;
		}
		e = err.cause;
	}
	return false;
}

async function ifPresent(run: () => Promise<unknown>): Promise<void> {
	try {
		await run();
	} catch (error) {
		if (!isMissingTable(error)) throw error;
	}
}

/** Deletes the user's OIDC codes and refresh tokens, for erasure. */
export async function eraseOidcGrants(db: Database, userId: string): Promise<void> {
	await ifPresent(() => db.delete(oidcAuthCodes).where(eq(oidcAuthCodes.userId, userId)));
	await ifPresent(() => db.delete(oidcRefreshTokens).where(eq(oidcRefreshTokens.userId, userId)));
}

/** True when the user is banned or deactivated, so long lived credentials must stop working. A user with no row is not affected. */
export async function isUserAccessEnded(db: Database, userId: string): Promise<boolean> {
	const [row] = await db
		.select({ banned: users.banned, banExpiresAt: users.banExpiresAt, metadata: users.metadata })
		.from(users)
		.where(eq(users.id, userId))
		.limit(1);
	if (!row) return false;
	if (row.metadata?.["scim:active"] === false) return true;
	if (Number(row.banned) !== 1) return false;
	return !row.banExpiresAt || row.banExpiresAt.getTime() > Date.now();
}

/** Revokes the user's agents and pushes every MCP revocation row for the user. */
export async function revokeUserMcpAccess(
	db: Database,
	bus: RevocationBus | null | undefined,
	userId: string,
	reason: string,
): Promise<void> {
	const owned = await revokeOwnedAgents(db, userId);
	// Unban does not bring old OIDC refresh tokens back.
	await ifPresent(() =>
		db
			.update(oidcRefreshTokens)
			// The epoch expiry tells a rotation in flight to revoke what it is about to store.
			.set({ revoked: true, expiresAt: new Date(0) })
			.where(eq(oidcRefreshTokens.userId, userId)),
	);
	await ifPresent(() =>
		db
			.update(refreshTokenFamilies)
			.set({ revoked: 1 })
			.where(eq(refreshTokenFamilies.userId, userId)),
	);
	await publishUserRevocation(bus, userId, owned, reason);
}
