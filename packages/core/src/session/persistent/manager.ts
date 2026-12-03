/** Hooks persistent sessions into the session manager: use tracking and the revocation cascade. */

import { MultiSessionLimitError } from "../multi-session.js";
import type { Session, SessionManager, SessionObserver } from "../session.js";
import type { PersistContext } from "./context.js";
import { rebindFamily, revokeBySession, revokeUserFamilies } from "./manage.js";

/** Bounds the once per process memory of sessions already reported as used. */
const USED_MAX = 65_536;

const text = (error: unknown): string => (error instanceof Error ? error.message : String(error));

export type PersistObserver = SessionObserver & Pick<PersistContext, "admit">;

export function createSessionObserver(context: () => PersistContext): PersistObserver {
	const used = new Set<string>();
	let cap: ((userId: string, replacing: string) => Promise<void>) | null = null;
	const guard = async (what: string, run: () => Promise<unknown>): Promise<boolean> => {
		try {
			await run();
			return true;
		} catch (error) {
			context().logger.warn(`theauth: ${what} failed`, { error: text(error) });
			return false;
		}
	};
	return {
		capacity(admit) {
			cap = admit;
		},
		async admit(userId, replacing) {
			try {
				await cap?.(userId, replacing);
				return true;
			} catch (error) {
				if (error instanceof MultiSessionLimitError) return false;
				throw error;
			}
		},
		async validated(sessionId, refreshed) {
			// Only a session minted by a refresh can be a successor, so others cost no write.
			if (!refreshed || used.has(sessionId)) return;
			if (used.size >= USED_MAX) used.clear();
			used.add(sessionId);
			const ctx = context();
			const marked = await guard("mark session family used", () =>
				ctx.store.markUsed(sessionId, ctx.clock()),
			);
			// Retry on the next request: a missed mark weakens reuse detection.
			if (!marked) used.delete(sessionId);
		},
		async evicted(sessionIds) {
			for (const id of sessionIds) {
				await guard("end evicted device", () =>
					revokeBySession(context(), id, "session_limit", { keepSession: true }),
				);
			}
		},
	};
}

/** Every explicit revocation through the manager ends the matching devices too. */
export function cascadeRevocations(ctx: PersistContext, base: SessionManager): SessionManager {
	// Sessions just rotated into a successor: revoking them is part of the rotation, not a logout.
	const rotatedAway = new Set<string>();
	return {
		...base,
		async create(userId, metadata, options): Promise<{ session: Session; token: string }> {
			const created = await base.create(userId, metadata, options);
			const replacing = options?.replacing;
			if (replacing && (await rebindFamily(ctx, replacing, created.session.id))) {
				if (rotatedAway.size >= USED_MAX) rotatedAway.clear();
				rotatedAway.add(replacing);
			}
			return created;
		},
		async revoke(sessionId) {
			try {
				// The family goes first, so a racing refresh cannot slip a new session past this.
				if (!rotatedAway.delete(sessionId)) await revokeBySession(ctx, sessionId, "revoked");
			} finally {
				await base.revoke(sessionId);
			}
		},
		async revokeAll(userId) {
			try {
				await revokeUserFamilies(ctx, userId, "revoked", { keepSessions: true });
			} finally {
				await base.revokeAll(userId);
			}
		},
	};
}
