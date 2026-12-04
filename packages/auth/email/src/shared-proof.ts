/**
 * The proof records core keeps beside this package's tables. Looked up at call time,
 * because an older core release in the peer range does not export them.
 */

import type { Database } from "@glinr/theauth";
import * as core from "@glinr/theauth";
import type { EmailAuthConfig } from "./types.js";

export function createSharedProof(db: Database, config: EmailAuthConfig) {
	const manager = config.sessionManager;
	const effects = manager ? { revokeSessions: (id: string) => manager.revokeAll(id) } : {};

	/** Clears core credentials of a contested account. True when it did. */
	async function settle(userId: string, contestedHere: boolean): Promise<boolean> {
		if (typeof core.settleContestedAccount === "function") {
			return core.settleContestedAccount(db, userId, effects);
		}
		if (!contestedHere) return false;
		throw new Error("TheAuth email: upgrade @glinr/theauth to settle a repeated sign-up.");
	}

	/** Clears core credentials of a never proven account. An older core only settles contests. */
	async function settleUnproven(userId: string, contestedHere: boolean): Promise<boolean> {
		if (typeof core.settleUnprovenAccount === "function") {
			return core.settleUnprovenAccount(db, userId, effects);
		}
		return settle(userId, contestedHere);
	}

	async function confirmAddress(userId: string): Promise<void> {
		await core.confirmChangedAddress?.(db, userId);
	}

	return { settle, settleUnproven, confirmAddress };
}
