/**
 * The proof records core keeps beside this package's tables. Looked up at call time,
 * so a core forced in below the peer range does not break the import.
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

	/** Clears what was added before the first mailbox proof. True when it did. */
	async function settleUnproven(
		userId: string,
		keep?: Parameters<typeof core.settleUnprovenAccount>[3],
	): Promise<boolean> {
		if (config.keepUnverifiedCredentials) return false;
		if (typeof core.settleUnprovenAccount !== "function") {
			throw new Error("TheAuth email: upgrade @glinr/theauth to 3.0.0 or later.");
		}
		return core.settleUnprovenAccount(db, userId, effects, keep);
	}

	async function confirmAddress(userId: string): Promise<void> {
		await core.confirmChangedAddress?.(db, userId);
	}

	return { settle, settleUnproven, confirmAddress };
}
