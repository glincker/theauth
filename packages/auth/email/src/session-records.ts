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

	function createSessionRecord(userId: string): { token: string; expiresAt: Date } {
		enforceSessionLimit(userId);
		const sessionId = randomUUID();
		const expiresAt = new Date(Date.now() + 60 * 60 * 24 * 7 * 1000); // 7 days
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

	return { createSessionRecord, revokeAllSessions };
}
