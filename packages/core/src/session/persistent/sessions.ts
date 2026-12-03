/** Session rows minted from a family. They bypass sign-in hooks, notices and the concurrent session cap. */

import { eq } from "drizzle-orm";
import { sessions } from "../../db/schema.js";
import { AUTH_EVENTS_KEY, LAST_ACTIVE_KEY, REFRESHED_KEY } from "../activity.js";
import { resolveAuthContext } from "../auth-context.js";
import type { Session } from "../session.js";
import type { PersistContext } from "./context.js";
import { toDate } from "./family.js";
import type { FamilyRow } from "./store.js";
import { signSessionToken } from "./token.js";

function sessionExpiry(ctx: PersistContext, family: FamilyRow): number {
	return Math.min(family.rotatedAt + ctx.sessionSeconds, family.expiresAt);
}

/** Depends only on the stored family, so every caller sees the same session. */
function sessionOf(ctx: PersistContext, family: FamilyRow): Session {
	return {
		id: family.sessionId,
		userId: family.userId,
		createdAt: toDate(family.createdAt),
		expiresAt: toDate(sessionExpiry(ctx, family)),
		...(ctx.sessionIdleMs !== undefined && { lastActiveAt: toDate(family.rotatedAt) }),
		auth: resolveAuthContext(family.authMethods, family.authTime),
	};
}

export function sessionTokenFor(
	ctx: PersistContext,
	family: FamilyRow,
	nonce: string,
): Promise<string> {
	return signSessionToken(ctx.sessionSecret, {
		sessionId: family.sessionId,
		nonce,
		issuedAt: family.rotatedAt,
		expiresAt: sessionExpiry(ctx, family),
	});
}

/** Keeps the original sign-in time and methods, so the session is never fresh or elevated. */
async function insertFamilySession(ctx: PersistContext, family: FamilyRow): Promise<Session> {
	const session = sessionOf(ctx, family);
	await ctx.db.insert(sessions).values({
		id: session.id,
		userId: session.userId,
		createdAt: session.createdAt,
		expiresAt: session.expiresAt,
		metadata: {
			[REFRESHED_KEY]: true,
			[AUTH_EVENTS_KEY]: family.authMethods,
			...(ctx.sessionIdleMs !== undefined && { [LAST_ACTIVE_KEY]: family.rotatedAt * 1000 }),
		},
	});
	return session;
}

/** The family's current session, inserted when missing. `created` tells the caller it wrote the row. */
export async function ensureFamilySession(
	ctx: PersistContext,
	family: FamilyRow,
): Promise<{ session: Session; created: boolean }> {
	const exists = async () => {
		const rows = await ctx.db
			.select({ id: sessions.id })
			.from(sessions)
			.where(eq(sessions.id, family.sessionId));
		return rows.length > 0;
	};
	if (await exists()) return { session: sessionOf(ctx, family), created: false };
	try {
		return { session: await insertFamilySession(ctx, family), created: true };
	} catch (error) {
		// A parallel refresh inserted it first.
		if (await exists()) return { session: sessionOf(ctx, family), created: false };
		throw error;
	}
}

export function newSessionId(ctx: PersistContext): string {
	return ctx.databaseHooks.newId("session");
}
