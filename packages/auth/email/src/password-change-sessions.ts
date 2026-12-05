/** What happens to a user's sessions when their password changes. */

import type { createSessionRecords } from "./session-records.js";
import type { EmailAuthConfig, EmailReplacementSession } from "./types.js";

const DEFAULT_COOKIE = "theauth_session";

interface PresentedSession {
	kind: "email" | "core";
	expiresAt: Date;
	metadata?: Record<string, unknown>;
}

function cookieToken(request: Request, name: string): string | null {
	for (const part of (request.headers.get("cookie") ?? "").split(";")) {
		const [key, ...value] = part.trim().split("=");
		if (key !== name) continue;
		try {
			return decodeURIComponent(value.join("="));
		} catch {
			return null;
		}
	}
	return null;
}

function bearerToken(request: Request): string | null {
	const header = request.headers.get("authorization");
	return header?.startsWith("Bearer ") ? header.slice(7) : null;
}

export function createPasswordChangeSessions(
	config: EmailAuthConfig,
	records: ReturnType<typeof createSessionRecords>,
) {
	const enabled = config.revokeSessionsOnPasswordChange !== false;
	const manager = config.sessionManager;
	const cookieName = manager?.cookieName ?? DEFAULT_COOKIE;

	async function revokeAll(userId: string): Promise<void> {
		// The manager goes first: its revocation fan-out only sees rows that still exist.
		try {
			await manager?.revokeAll(userId);
		} finally {
			records.revokeAllSessions(userId);
		}
	}

	/**
	 * Revokes on both sides of the credential write. The first pass means a failing store never
	 * leaves old sessions beside a new password, the second catches sign-ins made in between.
	 */
	async function writeEndingSessions(userId: string, write: () => Promise<void>): Promise<void> {
		if (!enabled) return write();
		await revokeAll(userId);
		try {
			await write();
		} finally {
			await revokeAll(userId);
		}
	}

	async function presented(userId: string, request?: Request): Promise<PresentedSession | null> {
		if (!request) return null;
		const token = bearerToken(request) ?? cookieToken(request, cookieName);
		if (!token) return null;
		const expiresAt = records.findSessionExpiry(userId, token);
		if (expiresAt) return { kind: "email", expiresAt };
		const session = await manager?.validate(token);
		if (session?.userId !== userId) return null;
		// An impersonation replacement would drop the marker and the short lifetime.
		if (session.metadata?.sessionType === "impersonation") return null;
		return { kind: "core", expiresAt: session.expiresAt, metadata: session.metadata };
	}

	async function replacement(
		userId: string,
		old: PresentedSession,
	): Promise<EmailReplacementSession | null> {
		if (old.kind === "email") return records.createSessionRecord(userId, old.expiresAt);
		if (!manager) return null;
		const { token, session } = await manager.create(userId, old.metadata, {
			notAfter: old.expiresAt,
		});
		// A core release without `notAfter` ignores it.
		if (session.expiresAt > old.expiresAt) {
			await manager.revoke(session.id);
			return null;
		}
		return { token, expiresAt: session.expiresAt };
	}

	/** The user of the session a request presents, from this module or the session manager. */
	async function sessionUser(request: Request): Promise<string | null> {
		const token = bearerToken(request) ?? cookieToken(request, cookieName);
		if (!token) return null;
		const own = records.findSessionUser(token);
		if (own) return own;
		try {
			return (await manager?.validate(token))?.userId ?? null;
		} catch {
			return null;
		}
	}

	/** A signed-in change: every session ends, and only a presented one is replaced. */
	async function change(
		userId: string,
		request: Request | undefined,
		write: () => Promise<void>,
	): Promise<{ success: boolean; session?: EmailReplacementSession | null }> {
		if (!enabled) {
			await write();
			return { success: true };
		}
		// Read before revoking. With no session there is no sign-in to carry over.
		const old = await presented(userId, request);
		await writeEndingSessions(userId, write);
		if (!old) return { success: true, session: null };
		try {
			return { success: true, session: await replacement(userId, old) };
		} catch {
			// The password is already changed: reporting a failure would mislead the caller.
			return { success: true, session: null };
		}
	}

	return { change, revokeAll, sessionUser, writeEndingSessions };
}

function isSecure(request: Request, baseUrl: string | undefined): boolean {
	if (baseUrl) return baseUrl.startsWith("https://");
	const { protocol, hostname } = new URL(request.url);
	const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(hostname);
	return !(protocol === "http:" && loopback);
}

/**
 * HTTP answer to a password change. A caller who sent the session cookie gets it replaced or
 * cleared. Only Bearer callers read `session.token` from the body, so HttpOnly holds.
 */
export function passwordChangeResponse(
	result: { success: boolean; session?: EmailReplacementSession | null },
	request: Request,
	options: { cookieName?: string; baseUrl?: string } = {},
): Response {
	const name = options.cookieName ?? DEFAULT_COOKIE;
	const headers = new Headers({ "Content-Type": "application/json" });
	const { session } = result;
	const bearer = bearerToken(request) !== null;
	if (session !== undefined && !bearer && cookieToken(request, name) !== null) {
		const attributes = ["Path=/", "HttpOnly", "SameSite=Lax"];
		if (isSecure(request, options.baseUrl)) attributes.push("Secure");
		if (session === null) {
			attributes.push("Max-Age=0");
		} else {
			const seconds = Math.floor((session.expiresAt.getTime() - Date.now()) / 1000);
			attributes.push(`Max-Age=${Math.max(0, seconds)}`);
		}
		const value = session ? encodeURIComponent(session.token) : "";
		headers.append("Set-Cookie", [`${name}=${value}`, ...attributes].join("; "));
	}
	const body =
		session && !bearer ? { ...result, session: { expiresAt: session.expiresAt } } : result;
	return new Response(JSON.stringify(body), { status: 200, headers });
}
