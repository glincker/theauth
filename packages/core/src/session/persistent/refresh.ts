/** The refresh state machine: classify the presented token against the family, then act once. */

import type { Result } from "../../mcp/types.js";
import type { Session } from "../session.js";
import { runRefreshChecks } from "./checks.js";
import type { PersistContext } from "./context.js";
import { familyExpired, familyView, rememberExpiry, toDate } from "./family.js";
import { advance, replay, reuse } from "./rotate.js";
import type { FamilyRow } from "./store.js";
import { hashVerifier, parseToken, sameText } from "./token.js";
import type {
	PersistentRefreshInput,
	PersistentRefreshOutcome,
	RefreshErrorCode,
} from "./types.js";

/** `retry` means the family moved on while we looked at it. */
export type Attempt = Result<PersistentRefreshOutcome> | "retry";

const MAX_ATTEMPTS = 4;

const MESSAGES: Record<RefreshErrorCode, string> = {
	remember_invalid: "Remember token is not valid",
	remember_expired: "Remember token expired",
	remember_reused: "Remember token was reused, sign in again",
	refresh_denied: "Refresh denied",
	refresh_unavailable: "Refresh temporarily unavailable",
};

export function refused(code: RefreshErrorCode): {
	success: false;
	error: { code: string; message: string };
} {
	return { success: false, error: { code, message: MESSAGES[code] } };
}

/** The generation of a presented verifier hash, or null when this family never issued it. */
export async function generationOf(
	ctx: PersistContext,
	family: FamilyRow,
	hash: string,
): Promise<number | null> {
	if (sameText(hash, family.verifierHash)) return family.generation;
	return ctx.store.tokenGeneration(family.id, hash);
}

/** A caller already holding the family's live session keeps its cookies. */
async function noop(
	ctx: PersistContext,
	family: FamilyRow,
	sessionToken: string | undefined,
): Promise<Attempt | null> {
	if (!sessionToken) return null;
	const session = await ctx
		.sessions()
		.validate(sessionToken)
		.catch(() => null);
	if (!session || session.id !== family.sessionId) return null;
	await ctx.store.markUsed(family.sessionId, ctx.clock());
	return kept(family, session);
}

/** The caller keeps its cookies. */
function kept(family: FamilyRow, session: Session): Attempt {
	return {
		success: true,
		data: {
			rotated: false,
			session,
			sessionToken: null,
			rememberToken: null,
			rememberExpiresAt: toDate(rememberExpiry(family)),
			family: familyView(family, { live: true, current: true }),
		},
	};
}

async function attempt(
	ctx: PersistContext,
	familyId: string,
	hash: string,
	input: PersistentRefreshInput,
): Promise<Attempt> {
	const family = await ctx.store.byId(familyId);
	if (!family) return refused("remember_invalid");
	const generation = await generationOf(ctx, family, hash);
	if (generation === null || family.revokedAt !== null || family.forgottenAt !== null) {
		return refused("remember_invalid");
	}
	const now = ctx.clock();
	if (familyExpired(family, now)) return refused("remember_expired");

	let rerotate = false;
	if (generation === family.generation) {
		const held = await noop(ctx, family, input.sessionToken);
		if (held) return held;
	} else if (generation === family.parentGeneration) {
		if (now <= family.rotatedAt + ctx.config.graceSeconds) {
			const checked = await runRefreshChecks(ctx, family);
			return checked.ok ? replay(ctx, family, input.rememberToken) : refused(checked.code);
		}
		if (family.usedAt !== null || family.rerotatedFrom === generation) {
			return reuse(ctx, family, generation);
		}
		// Lost response: the successor was never used, so one re-rotation from the parent is allowed.
		rerotate = true;
	} else {
		return reuse(ctx, family, generation);
	}
	const checked = await runRefreshChecks(ctx, family);
	if (!checked.ok) return refused(checked.code);
	if (!(await ctx.admit(family.userId, family.sessionId))) return refused("refresh_denied");
	return advance(ctx, family, input, { parent: generation, rerotate, stamp: checked.stamp });
}

/**
 * A live session in the same request wins: refreshing would replace it, and a remember token of
 * another user (an earlier sign-in on this browser) must never switch accounts.
 */
async function liveSessionWins(
	ctx: PersistContext,
	familyId: string,
	hash: string,
	sessionToken: string,
): Promise<Attempt | null> {
	const session = await ctx
		.sessions()
		.validate(sessionToken)
		.catch(() => null);
	if (!session) return null;
	const family = await ctx.store.byId(familyId);
	if (!family || (await generationOf(ctx, family, hash)) === null) {
		return refused("remember_invalid");
	}
	if (family.userId !== session.userId) return refused("remember_invalid");
	if (family.sessionId === session.id) return null;
	// A device that can no longer refresh must not look alive just because another session is.
	const dead =
		family.revokedAt !== null || family.forgottenAt !== null || familyExpired(family, ctx.clock());
	return dead ? refused("remember_invalid") : kept(family, session);
}

export async function refreshSession(
	ctx: PersistContext,
	input: PersistentRefreshInput,
): Promise<Result<PersistentRefreshOutcome>> {
	const parsed = parseToken(input.rememberToken);
	if (!parsed) return refused("remember_invalid");
	try {
		const hash = await hashVerifier(parsed.verifier);
		if (input.sessionToken) {
			const wins = await liveSessionWins(ctx, parsed.familyId, hash, input.sessionToken);
			if (wins && wins !== "retry") return wins;
		}
		for (let i = 0; i < MAX_ATTEMPTS; i++) {
			const result = await attempt(ctx, parsed.familyId, hash, input);
			if (result !== "retry") return result;
		}
	} catch (error) {
		ctx.logger.warn("theauth: refresh failed", {
			familyId: parsed.familyId,
			error: error instanceof Error ? error.message : String(error),
		});
	}
	return refused("refresh_unavailable");
}
