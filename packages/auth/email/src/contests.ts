/**
 * Accounts somebody signed up for again while the address was still unverified. Whoever
 * proves the mailbox later cannot be assumed to be the person who chose the password.
 */

import type { Database } from "@glinr/theauth";
import { queryRaw, runRaw } from "./db-raw.js";

export function createContests(db: Database) {
	function isContested(userId: string): boolean {
		const rows = queryRaw(db, `SELECT user_id FROM theauth_email_contests WHERE user_id = ?`, [
			userId,
		]);
		return rows.length > 0;
	}

	/** Records a repeated sign-up. Reads on both outcomes, so a matching password costs the same. */
	function note(userId: string, samePassword: boolean): void {
		if (isContested(userId) || samePassword) return;
		runRaw(db, `INSERT OR IGNORE INTO theauth_email_contests (user_id, created_at) VALUES (?, ?)`, [
			userId,
			Date.now(),
		]);
	}

	function settle(userId: string): void {
		runRaw(db, `DELETE FROM theauth_email_contests WHERE user_id = ?`, [userId]);
	}

	return { isContested, note, settle };
}
