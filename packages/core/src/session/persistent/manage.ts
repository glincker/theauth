/** Family lifecycle outside the refresh path: create, list, rename, forget, rebind and revoke. */

import { inArray } from "drizzle-orm";
import { generateId } from "../../crypto/web-crypto.js";
import { sessions } from "../../db/schema.js";
import type { Result } from "../../mcp/types.js";
import { LAST_ACTIVE_KEY } from "../activity.js";
import type { Session } from "../session.js";
import type { EndDevicesOptions } from "./cascade.js";
import type { PersistContext } from "./context.js";
import { limitsFor, revokeFamily } from "./context.js";
import { familyExpired, familyView, rememberExpiry, toDate } from "./family.js";
import { generationOf } from "./refresh.js";
import { securityStamp } from "./stamp.js";
import type { FamilyInsert, FamilyRow } from "./store.js";
import { formatToken, hashVerifier, parseToken, randomVerifier } from "./token.js";
import type { RememberMethod, SessionFamilyView } from "./types.js";

const MAX_LABEL = 100;

export interface DeviceDetails {
	method: RememberMethod;
	userAgent: string;
	ip: string;
}

/** Starts a family for a freshly issued full session. */
export async function createFamily(
	ctx: PersistContext,
	session: Session,
	details: DeviceDetails,
): Promise<{ rememberToken: string; rememberExpiresAt: Date }> {
	const now = ctx.clock();
	const signedIn = Math.min(Math.floor(session.createdAt.getTime() / 1000), now);
	const limits = await limitsFor(ctx, session.userId, details.method);
	const verifier = randomVerifier();
	const family = {
		id: generateId(),
		userId: session.userId,
		sessionId: session.id,
		previousSessionId: null,
		generation: 0,
		parentGeneration: -1,
		rerotatedFrom: -1,
		verifierHash: await hashVerifier(verifier),
		securityStamp: await securityStamp(ctx, session.userId),
		method: details.method,
		authMethods: session.auth?.events ?? [],
		authTime: session.auth?.authTime ?? signedIn,
		userAgent: details.userAgent,
		ip: details.ip,
		label: "",
		createdAt: signedIn,
		rotatedAt: now,
		lastUsedAt: now,
		usedAt: null,
		idleTimeoutSeconds: limits.idle,
		expiresAt: signedIn + limits.absolute,
		forgottenAt: null,
		revokedAt: null,
		revokeReason: "",
	} satisfies FamilyInsert;
	if (familyExpired(family, now)) throw new Error("theauth: session is too old to be remembered");
	// A session belongs to one family: remembering it again replaces the earlier one.
	const earlier = await ctx.store.bySessionId(session.id);
	if (earlier?.sessionId === session.id) {
		await revokeFamily(ctx, earlier.id, "replaced", { keepSession: true });
	}
	await ctx.store.create(family);
	return {
		rememberToken: formatToken(family.id, verifier),
		rememberExpiresAt: toDate(rememberExpiry(family)),
	};
}

/** The family a remember token belongs to, current or past. Logout uses it after the session died. */
export async function verifyToken(ctx: PersistContext, token: string): Promise<FamilyRow | null> {
	const parsed = parseToken(token);
	if (!parsed) return null;
	const family = await ctx.store.byId(parsed.familyId);
	if (!family) return null;
	const hash = await hashVerifier(parsed.verifier);
	return (await generationOf(ctx, family, hash)) === null ? null : family;
}

export async function revokeBySession(
	ctx: PersistContext,
	sessionId: string,
	reason: string,
	options: { keepSession?: boolean } = {},
): Promise<FamilyRow | null> {
	const family = await ctx.store.bySessionId(sessionId);
	if (!family || family.revokedAt !== null) return null;
	return revokeFamily(ctx, family.id, reason, options);
}

/** Ends every family of a user except the one holding `exceptSessionId`. Returns the count. */
export async function revokeUserFamilies(
	ctx: PersistContext,
	userId: string,
	reason: string,
	options: EndDevicesOptions & { exceptSessionId?: string } = {},
): Promise<number> {
	const families = await ctx.store.listUnrevoked(userId, options.exceptSessionId);
	for (const family of families) {
		await revokeFamily(ctx, family.id, reason, { keepSession: options.keepSessions === true });
	}
	return families.length;
}

async function liveSessionIds(ctx: PersistContext, ids: string[]): Promise<Set<string>> {
	if (ids.length === 0) return new Set();
	const nowMs = ctx.clock() * 1000;
	const rows = await ctx.db.select().from(sessions).where(inArray(sessions.id, ids));
	const live = rows.filter((row) => {
		if (row.expiresAt.getTime() <= nowMs) return false;
		const last = row.metadata?.[LAST_ACTIVE_KEY];
		if (ctx.sessionIdleMs === undefined || typeof last !== "number") return true;
		return nowMs - last < ctx.sessionIdleMs;
	});
	return new Set(live.map((row) => row.id));
}

/** Devices that can still refresh or still hold a live session. */
export async function listFamilies(
	ctx: PersistContext,
	userId: string,
	currentSessionId?: string,
): Promise<SessionFamilyView[]> {
	const now = ctx.clock();
	const rows = (await ctx.store.listUnrevoked(userId)).filter((f) => !familyExpired(f, now));
	const live = await liveSessionIds(
		ctx,
		rows.map((f) => f.sessionId),
	);
	return rows
		.filter((f) => f.forgottenAt === null || live.has(f.sessionId))
		.map((f) =>
			familyView(f, { live: live.has(f.sessionId), current: f.sessionId === currentSessionId }),
		);
}

const NOT_FOUND = {
	success: false,
	error: { code: "not_found", message: "Device not found" },
} as const;

/** Another user's family reads exactly like a missing one. */
async function owned(
	ctx: PersistContext,
	userId: string,
	familyId: string,
): Promise<FamilyRow | null> {
	const family = await ctx.store.byId(familyId);
	return family && family.userId === userId && family.revokedAt === null ? family : null;
}

export async function renameFamily(
	ctx: PersistContext,
	userId: string,
	familyId: string,
	label: string,
): Promise<Result<{ familyId: string }>> {
	const trimmed = label.trim();
	if (new TextEncoder().encode(trimmed).length > MAX_LABEL) {
		return {
			success: false,
			error: { code: "invalid_body", message: `Label must be at most ${MAX_LABEL} bytes` },
		};
	}
	if (!(await owned(ctx, userId, familyId))) return NOT_FOUND;
	await ctx.store.rename(familyId, trimmed);
	return { success: true, data: { familyId } };
}

export async function revokeOwned(
	ctx: PersistContext,
	userId: string,
	familyId: string,
): Promise<Result<{ sessionId: string }>> {
	if (!(await owned(ctx, userId, familyId))) return NOT_FOUND;
	const family = await revokeFamily(ctx, familyId, "revoked");
	return family ? { success: true, data: { sessionId: family.sessionId } } : NOT_FOUND;
}

export async function forgetOwned(
	ctx: PersistContext,
	userId: string,
	familyId: string,
): Promise<Result<{ sessionId: string }>> {
	const family = await owned(ctx, userId, familyId);
	if (!family) return NOT_FOUND;
	await ctx.store.forget(familyId, ctx.clock());
	return { success: true, data: { sessionId: family.sessionId } };
}

/** Moves a family to the session that replaced its current one. True when a family moved. */
export async function rebindFamily(
	ctx: PersistContext,
	from: string,
	to: string,
): Promise<boolean> {
	const family = await ctx.store.bySessionId(from);
	return family !== null && (await ctx.store.rebind(family.id, from, to)) > 0;
}
