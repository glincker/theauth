/**
 * Session management for TheAuth.
 *
 * Provides signed JWT session tokens backed by a `theauth_sessions` database
 * table.  Each token carries the session ID as its `sub` claim; the full
 * session record (including metadata and expiry) lives in the database so
 * it can be revoked server-side at any time.
 *
 * Tokens are signed with HS256 via `jose` – the same library used for agent
 * JWT tokens elsewhere in TheAuth.
 *
 * @example
 * ```typescript
 * const theauth = await createTheAuth({ ... });
 * const sessions = theauth.auth.session;
 *
 * // On login
 * const { token } = await sessions.create(user.id, { role: 'admin' });
 * setCookie('theauth_session', token, { httpOnly: true, sameSite: 'lax' });
 *
 * // On each request
 * const session = await sessions.validate(token);
 * if (!session) return new Response('Unauthorized', { status: 401 });
 *
 * // On logout
 * await sessions.revoke(session.id);
 * ```
 */

import { and, eq } from "drizzle-orm";
import { jwtVerify, SignJWT } from "jose";
import { generateId } from "../crypto/web-crypto.js";
import type { Database } from "../db/database.js";
import { sessions } from "../db/schema.js";
import { MultiSessionLimitError } from "./multi-session.js";

// Public types

export interface SessionConfig {
	/** Signing secret for session tokens. Must be at least 32 characters. */
	secret: string;
	/**
	 * Session lifetime in seconds.
	 * Defaults to 604 800 (7 days).
	 */
	maxAge?: number;
	/**
	 * Name of the cookie used to transport the session token.
	 * Defaults to `theauth_session`.
	 */
	cookieName?: string;
	/**
	 * Maximum concurrent (non-expired) sessions per user. Unset means no limit.
	 * Impersonation sessions are neither counted nor limited.
	 */
	maxConcurrent?: number;
	/**
	 * What to do when `maxConcurrent` is reached on a new session.
	 * `evict-oldest` (default) revokes the oldest sessions, `reject` makes
	 * `create()` throw a `MultiSessionLimitError`.
	 */
	onLimit?: "evict-oldest" | "reject";
	/**
	 * Called after sessions are revoked (explicit revoke, revokeAll or limit
	 * eviction). Used to fan out back-channel logout. Failures are swallowed so
	 * they never block revocation.
	 */
	onRevoke?: (revoked: Session[]) => Promise<void> | void;
}

export interface Session {
	id: string;
	userId: string;
	expiresAt: Date;
	createdAt: Date;
	metadata?: Record<string, unknown>;
}

export interface CreateSessionOptions {
	/**
	 * A session this one replaces (refresh). It is ignored when `maxConcurrent`
	 * is applied, so a refresh at the cap does not evict another device.
	 */
	replacing?: string;
	/** The new session expires no later than this. */
	notAfter?: Date;
}

export interface SessionManager {
	/** Name of the cookie that carries the session token. The built-in manager always sets it. */
	readonly cookieName?: string;

	/**
	 * Create a new session for the given user.
	 *
	 * Persists the session to `theauth_sessions` and returns both the
	 * session record and a signed JWT that the client should store (e.g. in a
	 * `Set-Cookie` header).
	 */
	create(
		userId: string,
		metadata?: Record<string, unknown>,
		options?: CreateSessionOptions,
	): Promise<{ session: Session; token: string }>;

	/**
	 * Validate a session token.
	 *
	 * Verifies the JWT signature, checks the database record exists, and
	 * confirms the session has not expired.  Returns `null` for any failure.
	 */
	validate(token: string): Promise<Session | null>;

	/**
	 * Revoke a single session by its ID.
	 *
	 * The session is deleted from the database; any token that encoded this
	 * session ID will fail `validate()` immediately.
	 */
	revoke(sessionId: string): Promise<void>;

	/**
	 * Revoke all sessions for a user (e.g. on password change or account deletion).
	 */
	revokeAll(userId: string): Promise<void>;

	/**
	 * List all active sessions for a user, ordered by creation time descending.
	 */
	list(userId: string): Promise<Session[]>;
}

// Default values

const DEFAULT_MAX_AGE_SECONDS = 60 * 60 * 24 * 7; // 7 days

// Factory

/**
 * Create a `SessionManager` backed by the `theauth_sessions` database table.
 *
 * @param config Session configuration (secret, maxAge, cookieName).
 * @param db     The Drizzle database instance from `createDatabase()`.
 */
export function createSessionManager(config: SessionConfig, db: Database): SessionManager {
	if (!config.secret || config.secret.length < 32) {
		throw new Error("SessionManager: secret must be at least 32 characters.");
	}

	const maxAge = config.maxAge ?? DEFAULT_MAX_AGE_SECONDS;
	const keyObject = new TextEncoder().encode(config.secret);
	const maxConcurrent =
		config.maxConcurrent !== undefined && config.maxConcurrent >= 1
			? Math.floor(config.maxConcurrent)
			: undefined;
	const onLimit = config.onLimit ?? "evict-oldest";

	// helpers

	function rowToSession(row: {
		id: string;
		userId: string;
		expiresAt: Date;
		createdAt: Date;
		metadata: Record<string, unknown> | null;
	}): Session {
		return {
			id: row.id,
			userId: row.userId,
			expiresAt: row.expiresAt,
			createdAt: row.createdAt,
			...(row.metadata !== null && { metadata: row.metadata }),
		};
	}

	/** Covers rows written before the impersonation deadline was applied to `expiresAt`. */
	function isExpired(
		row: { expiresAt: Date; metadata: Record<string, unknown> | null },
		now: Date,
	): boolean {
		if (row.expiresAt <= now) return true;
		if (row.metadata?.sessionType !== "impersonation") return false;
		const deadline = row.metadata.impersonationExpiresAt;
		return typeof deadline === "string" && new Date(deadline) <= now;
	}

	// public API

	/**
	 * Apply `maxConcurrent` before a new session is inserted. Evicts the oldest
	 * active sessions (leaving room for the new one) or rejects.
	 */
	async function enforceLimit(
		userId: string,
		metadata?: Record<string, unknown>,
		replacing?: string,
	): Promise<void> {
		if (maxConcurrent === undefined) return;
		if (metadata?.sessionType === "impersonation") return;

		const now = new Date();
		const rows = await db
			.select({
				id: sessions.id,
				expiresAt: sessions.expiresAt,
				createdAt: sessions.createdAt,
				metadata: sessions.metadata,
			})
			.from(sessions)
			.where(eq(sessions.userId, userId));

		const active = rows
			.filter(
				(r) =>
					r.id !== replacing && r.expiresAt > now && r.metadata?.sessionType !== "impersonation",
			)
			.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());

		if (active.length < maxConcurrent) return;
		if (onLimit === "reject") throw new MultiSessionLimitError(userId, maxConcurrent);

		const evicted = active.slice(0, active.length - maxConcurrent + 1);
		for (const old of evicted) {
			await db.delete(sessions).where(eq(sessions.id, old.id));
		}
		await notifyRevoked(
			evicted.map((r) => ({
				id: r.id,
				userId,
				expiresAt: r.expiresAt,
				createdAt: r.createdAt,
			})),
		);
	}

	async function notifyRevoked(revoked: Session[]): Promise<void> {
		if (!config.onRevoke || revoked.length === 0) return;
		try {
			await config.onRevoke(revoked);
		} catch {
			// Fan-out is best effort and must not block revocation.
		}
	}

	/**
	 * Count-then-insert is racy: concurrent sign-ins can all pass the pre-check.
	 * After the insert, recount and drop sessions beyond the cap. A newcomer that
	 * lost the race removes itself and throws.
	 */
	async function reconcileLimit(
		userId: string,
		newId: string,
		metadata?: Record<string, unknown>,
		replacing?: string,
	): Promise<void> {
		if (maxConcurrent === undefined) return;
		if (metadata?.sessionType === "impersonation") return;

		const now = new Date();
		const rows = await db
			.select({
				id: sessions.id,
				expiresAt: sessions.expiresAt,
				createdAt: sessions.createdAt,
				metadata: sessions.metadata,
			})
			.from(sessions)
			.where(eq(sessions.userId, userId));
		const active = rows
			.filter(
				(r) =>
					r.id !== replacing && r.expiresAt > now && r.metadata?.sessionType !== "impersonation",
			)
			.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : 1));
		if (active.length <= maxConcurrent) return;

		// Every racer ranks by the same total order (createdAt, then id), so they
		// agree on who stays. Reject mode keeps the oldest, evict mode the newest.
		const keep =
			onLimit === "reject" ? active.slice(0, maxConcurrent) : active.slice(-maxConcurrent);
		const dropped = active.filter((r) => !keep.includes(r));
		for (const row of dropped) {
			await db.delete(sessions).where(eq(sessions.id, row.id));
		}
		if (onLimit === "evict-oldest") {
			await notifyRevoked(
				dropped
					.filter((r) => r.id !== newId)
					.map((r) => ({ id: r.id, userId, expiresAt: r.expiresAt, createdAt: r.createdAt })),
			);
		}
		// Losing the race means this session was dropped: do not hand out a dead token.
		if (dropped.some((r) => r.id === newId))
			throw new MultiSessionLimitError(userId, maxConcurrent);
	}

	async function create(
		userId: string,
		metadata?: Record<string, unknown>,
		options?: CreateSessionOptions,
	): Promise<{ session: Session; token: string }> {
		await enforceLimit(userId, metadata, options?.replacing);
		const id = generateId();
		const now = new Date();
		let expiresAt = new Date(now.getTime() + maxAge * 1000);
		if (options?.notAfter && expiresAt > options.notAfter) expiresAt = options.notAfter;

		await db.insert(sessions).values({
			id,
			userId,
			expiresAt,
			metadata: metadata ?? null,
			createdAt: now,
		});
		await reconcileLimit(userId, id, metadata, options?.replacing);

		const token = await new SignJWT({ sub: id })
			.setProtectedHeader({ alg: "HS256" })
			.setIssuedAt()
			.setExpirationTime(Math.floor(expiresAt.getTime() / 1000))
			.sign(keyObject);

		const session: Session = {
			id,
			userId,
			expiresAt,
			createdAt: now,
			...(metadata !== undefined && { metadata }),
		};

		return { session, token };
	}

	async function validate(token: string): Promise<Session | null> {
		let sessionId: string;

		try {
			const { payload } = await jwtVerify(token, keyObject);
			if (typeof payload.sub !== "string" || !payload.sub) return null;
			sessionId = payload.sub;
		} catch {
			return null;
		}

		const now = new Date();

		const rows = await db
			.select()
			.from(sessions)
			.where(and(eq(sessions.id, sessionId)));

		const row = rows[0];
		if (!row) return null;

		// Belt-and-suspenders: also check DB expiry (token expiry is the same but
		// allows for clock skew during revokeAll / manual deletion flows).
		if (isExpired(row, now)) {
			// Clean up expired row opportunistically.
			await db.delete(sessions).where(eq(sessions.id, sessionId));
			return null;
		}

		return rowToSession(row);
	}

	async function revoke(sessionId: string): Promise<void> {
		const rows = config.onRevoke
			? await db.select().from(sessions).where(eq(sessions.id, sessionId))
			: [];
		await db.delete(sessions).where(eq(sessions.id, sessionId));
		await notifyRevoked(rows.map(rowToSession));
	}

	async function revokeAll(userId: string): Promise<void> {
		const rows = config.onRevoke
			? await db.select().from(sessions).where(eq(sessions.userId, userId))
			: [];
		await db.delete(sessions).where(eq(sessions.userId, userId));
		await notifyRevoked(rows.map(rowToSession));
	}

	async function list(userId: string): Promise<Session[]> {
		const now = new Date();

		const rows = await db
			.select()
			.from(sessions)
			.where(and(eq(sessions.userId, userId)));

		// Filter out expired sessions (they may not have been cleaned up yet)
		// and sort newest first.
		return rows
			.filter((row) => !isExpired(row, now))
			.sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
			.map(rowToSession);
	}

	return {
		create,
		validate,
		revoke,
		revokeAll,
		list,
		cookieName: config.cookieName ?? "theauth_session",
	};
}
