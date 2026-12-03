/** Rotation, grace window replay and reuse handling. */

import { recordUserDenial } from "../banned.js";
import type { Session } from "../session.js";
import type { PersistContext } from "./context.js";
import { limitsFor, revokeFamily } from "./context.js";
import { familyView, rememberExpiry, toDate } from "./family.js";
import type { Attempt } from "./refresh.js";
import { refused } from "./refresh.js";
import { ensureFamilySession, newSessionId, sessionTokenFor } from "./sessions.js";
import type { FamilyRow } from "./store.js";
import { derive, formatToken, hashVerifier, sameText } from "./token.js";
import type { PersistentRefreshInput, RememberMethod } from "./types.js";

function rotated(
	family: FamilyRow,
	session: Session,
	sessionToken: string,
	verifier: string,
): Attempt {
	return {
		success: true,
		data: {
			rotated: true,
			session,
			sessionToken,
			rememberToken: formatToken(family.id, verifier),
			rememberExpiresAt: toDate(rememberExpiry(family)),
			family: familyView(family, { live: true, current: true }),
		},
	};
}

/**
 * Re-reads a family after writing a session for it: logout wins, so a family that ended meanwhile
 * (or cannot be read) takes the session with it. Returns the family while it is alive.
 */
async function stillLive(
	ctx: PersistContext,
	familyId: string,
	sessionId: string,
): Promise<FamilyRow | null> {
	let family: FamilyRow | null;
	try {
		family = await ctx.store.byId(familyId);
	} catch (error) {
		await ctx.sessions().revoke(sessionId);
		throw error;
	}
	if (family && family.revokedAt === null && family.forgottenAt === null) return family;
	await ctx.sessions().revoke(sessionId);
	return null;
}

export async function advance(
	ctx: PersistContext,
	family: FamilyRow,
	input: PersistentRefreshInput,
	step: { parent: number; rerotate: boolean; stamp: string },
): Promise<Attempt> {
	const generation = family.generation + 1;
	const next = await derive(ctx.config.secret, family.id, generation, input.rememberToken);
	const limits = await limitsFor(ctx, family.userId, family.method as RememberMethod);
	const idle = Math.min(limits.idle, family.idleTimeoutSeconds);
	const expiresAt = Math.min(family.createdAt + limits.absolute, family.expiresAt);
	const now = ctx.clock();
	if (now >= expiresAt) return refused("remember_expired");

	const verifierHash = await hashVerifier(next.verifier);
	await ctx.store.addToken({ familyId: family.id, verifierHash, generation, createdAt: now });
	const updated: FamilyRow = {
		...family,
		generation,
		parentGeneration: step.parent,
		rerotatedFrom: step.rerotate ? step.parent : family.rerotatedFrom,
		verifierHash,
		securityStamp: step.stamp,
		sessionId: newSessionId(ctx),
		previousSessionId: family.sessionId,
		userAgent: input.userAgent ?? family.userAgent,
		ip: input.ip ?? family.ip,
		rotatedAt: now,
		lastUsedAt: now,
		usedAt: null,
		idleTimeoutSeconds: idle,
		expiresAt,
	};
	const won = await ctx.store.advance({
		familyId: family.id,
		fromGeneration: family.generation,
		parentGeneration: step.parent,
		rerotate: step.rerotate,
		verifierHash,
		securityStamp: step.stamp,
		sessionId: updated.sessionId,
		fromSessionId: family.sessionId,
		userAgent: updated.userAgent,
		ip: updated.ip,
		at: now,
		idleTimeoutSeconds: idle,
		expiresAt,
	});
	if (won === 0) return "retry";
	// A failure from here is repaired by a replay inside the grace window.
	const { session } = await ensureFamilySession(ctx, updated);
	await ctx.sessions().revoke(family.sessionId);
	if ((await stillLive(ctx, family.id, session.id)) === null) return refused("remember_invalid");
	const token = await sessionTokenFor(ctx, updated, next.sessionNonce);
	return rotated(updated, session, token, next.verifier);
}

/** Returns the successor already issued for the parent token, identical for every caller. */
export async function replay(
	ctx: PersistContext,
	family: FamilyRow,
	presented: string,
): Promise<Attempt> {
	for (const secret of [ctx.config.secret, ...ctx.config.previousSecrets]) {
		const next = await derive(secret, family.id, family.generation, presented);
		if (!sameText(await hashVerifier(next.verifier), family.verifierHash)) continue;
		const { session, created } = await ensureFamilySession(ctx, family);
		const current = await stillLive(ctx, family.id, session.id);
		if (!current) return refused("remember_invalid");
		if (created && current.sessionId !== session.id) {
			await ctx.sessions().revoke(session.id);
			return "retry";
		}
		const token = await sessionTokenFor(ctx, family, next.sessionNonce);
		return rotated(family, session, token, next.verifier);
	}
	return refused("refresh_unavailable");
}

export async function reuse(
	ctx: PersistContext,
	family: FamilyRow,
	presentedGeneration: number,
): Promise<Attempt> {
	await revokeFamily(ctx, family.id, "reuse");
	ctx.logger.warn("theauth: remember token reuse detected", {
		familyId: family.id,
		userId: family.userId,
		presentedGeneration,
		currentGeneration: family.generation,
	});
	await recordUserDenial(ctx.db, family.userId, "session.reuse_detected", "remember_token_reused");
	try {
		await ctx.config.options.onReuse?.(familyView(family, { live: false, current: false }));
	} catch (error) {
		ctx.logger.warn("theauth: onReuse hook failed", {
			familyId: family.id,
			error: error instanceof Error ? error.message : String(error),
		});
	}
	return refused("remember_reused");
}
