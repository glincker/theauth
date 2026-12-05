import { randomUUID } from "node:crypto";
import type { Database } from "@glinr/theauth";
import { queryRaw, runRaw } from "./db-raw.js";
import { EmailAuthError, ErrorCodes } from "./errors.js";
import type { EmailAuthConfig } from "./types.js";

/** This module's sessions: a random bearer token that is the `theauth_sessions` row id. */
export function createSessionRecords(db: Database, config: EmailAuthConfig) {
	function enforceSessionLimit(userId: string): void {
		const max = config.sessionLimit?.maxConcurrent;
		if (max === undefined || max < 1) return;
		const rows = queryRaw(
			db,
			`SELECT id, expires_at FROM theauth_sessions WHERE user_id = ? ORDER BY created_at ASC`,
			[userId],
		) as Array<Record<string, unknown>>;
		// Rows may carry seconds (core session manager) or ms (this module).
		const nowMs = Date.now();
		const active = rows.filter((r) => {
			const exp = Number(r.expires_at);
			return (exp < 1e11 ? exp * 1000 : exp) > nowMs;
		});
		if (active.length < max) return;
		if (config.sessionLimit?.onLimit === "reject") {
			throw new EmailAuthError(
				ErrorCodes.SESSION_LIMIT_REACHED,
				`Maximum of ${max} concurrent sessions reached.`,
			);
		}
		for (const row of active.slice(0, active.length - max + 1)) {
			runRaw(db, `DELETE FROM theauth_sessions WHERE id = ?`, [String(row.id)]);
		}
	}

	function createSessionRecord(
		userId: string,
		notAfter?: Date,
	): { token: string; expiresAt: Date } {
		enforceSessionLimit(userId);
		const sessionId = randomUUID();
		let expiresAt = new Date(Date.now() + 60 * 60 * 24 * 7 * 1000); // 7 days
		if (notAfter && expiresAt > notAfter) expiresAt = notAfter;
		const now = new Date();

		runRaw(
			db,
			`INSERT INTO theauth_sessions (id, user_id, expires_at, metadata, created_at)
			 VALUES (?, ?, ?, NULL, ?)`,
			[sessionId, userId, expiresAt.getTime(), now.getTime()],
		);

		return { token: sessionId, expiresAt };
	}

	function revokeAllSessions(userId: string): void {
		runRaw(db, `DELETE FROM theauth_sessions WHERE user_id = ?`, [userId]);
	}

	/**
	 * Expiry of a live session this module issued to the user, or null. Its rows carry no metadata
	 * and millisecond expiry, so the id of a core session is not accepted as a token.
	 */
	function findSessionExpiry(userId: string, token: string): Date | null {
		const rows = queryRaw(
			db,
			`SELECT expires_at, metadata FROM theauth_sessions WHERE id = ? AND user_id = ?`,
			[token, userId],
		) as Array<Record<string, unknown>>;
		const row = rows[0];
		if (!row || row.metadata !== null) return null;
		const expiresAt = Number(row.expires_at);
		return expiresAt >= 1e11 && expiresAt > Date.now() ? new Date(expiresAt) : null;
	}

	/** Owner of a live session this module issued, or null. */
	function findSessionUser(token: string): string | null {
		const rows = queryRaw(db, `SELECT user_id FROM theauth_sessions WHERE id = ?`, [
			token,
		]) as Array<Record<string, unknown>>;
		const userId = rows[0]?.user_id;
		if (typeof userId !== "string") return null;
		return findSessionExpiry(userId, token) ? userId : null;
	}

	return { createSessionRecord, revokeAllSessions, findSessionExpiry, findSessionUser };
}
