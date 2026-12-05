/** What happens to a user's sessions when their password changes. */

import { buildClearCookie, buildSessionSetCookie, extractToken } from "../plugin/helpers.js";
import type { Session, SessionManager } from "../session/session.js";

export interface PasswordChangeSessionOptions {
	/**
	 * Revoke all sessions on a password change, including a forced one. A caller who presented a
	 * session gets a replacement. Default: true.
	 */
	revokeSessionsOnPasswordChange?: boolean;
}

export interface ReplacementSession {
	token: string;
	expiresAt: Date;
	/** Carried over so the replacement cookie keeps the browser session choice. */
	rememberMe?: boolean;
}

export interface PasswordChangeResult {
	success: boolean;
	/** Unset when sessions were left alone. `null` when all ended and none replaces them, for example when the request presented none. */
	session?: ReplacementSession | null;
}

async function callerSession(
	sessionManager: SessionManager,
	userId: string,
	request: Request | undefined,
): Promise<Session | null> {
	if (!request) return null;
	const token = extractToken(request, sessionManager.cookieName);
	if (!token) return null;
	const session = await sessionManager.validate(token);
	return session?.userId === userId ? session : null;
}

/**
 * Revokes on both sides of the credential write. The first pass means a failing store never
 * leaves old sessions beside a new password, the second catches sign-ins made in between.
 */
async function writeEndingSessions(
	sessionManager: SessionManager,
	userId: string,
	write: () => Promise<void>,
): Promise<void> {
	await sessionManager.revokeAll(userId);
	try {
		await write();
	} finally {
		await sessionManager.revokeAll(userId);
	}
}

/**
 * Ends all of the user's sessions around `write`. Only a caller who presented one of them gets a
 * replacement, expiring no later than it did. Creating it last keeps it clear of `maxConcurrent`.
 */
export async function replaceSessionsAfterPasswordChange(
	sessionManager: SessionManager,
	userId: string,
	request?: Request,
	write: () => Promise<void> = async () => {},
): Promise<ReplacementSession | null> {
	const current = await callerSession(sessionManager, userId, request);
	await writeEndingSessions(sessionManager, userId, write);
	// Without a session there is no sign-in to carry over: one made here would skip 2FA and
	// verification. An impersonation replacement would drop the marker and the short lifetime.
	if (!current || current.metadata?.sessionType === "impersonation") return null;
	try {
		// Metadata such as the IdP `sid` has to follow, or back-channel logout misses the session.
		const { token, session } = await sessionManager.create(userId, current.metadata, {
			notAfter: current.expiresAt,
			// The change just proved the current password.
			authMethods: ["password"],
			...(current.rememberMe !== undefined && { rememberMe: current.rememberMe }),
		});
		return {
			token,
			expiresAt: session.expiresAt,
			...(session.rememberMe !== undefined && { rememberMe: session.rememberMe }),
		};
	} catch {
		// The password is already changed: reporting a failure would mislead the caller.
		return null;
	}
}

/** Runs a signed-in password change. `write` stores the new hash. */
export async function passwordChangeResult(
	options: PasswordChangeSessionOptions,
	sessionManager: SessionManager,
	userId: string,
	request: Request | undefined,
	write: () => Promise<void>,
): Promise<PasswordChangeResult> {
	if (options.revokeSessionsOnPasswordChange === false) {
		await write();
		return { success: true };
	}
	const session = await replaceSessionsAfterPasswordChange(sessionManager, userId, request, write);
	return { success: true, session };
}

/** A forced change has no session to replace: the sign-in that follows the gate issues one. */
export async function changePasswordEndingSessions(
	options: PasswordChangeSessionOptions,
	sessionManager: SessionManager,
	userId: string,
	write: () => Promise<void>,
): Promise<void> {
	if (options.revokeSessionsOnPasswordChange === false) return write();
	await writeEndingSessions(sessionManager, userId, write);
}

/**
 * HTTP answer to a signed-in password change, setting or clearing the session cookie. Only a
 * Bearer caller reads the token from the body: for a cookie caller that would undo HttpOnly.
 */
export function passwordChangeResponse(
	result: PasswordChangeResult,
	request: Request,
	cookieName = "theauth_session",
	secure = true,
): Response {
	const { success, session } = result;
	const headers = new Headers({ "Content-Type": "application/json" });
	const bearer = request.headers.get("authorization")?.startsWith("Bearer ") === true;
	if (bearer) {
		// A bearer caller reads the token from the body and has no cookie to replace.
	} else if (session) {
		headers.append("Set-Cookie", buildSessionSetCookie(cookieName, session.token, session, secure));
	} else if (session === null) {
		headers.append("Set-Cookie", buildClearCookie(cookieName, "/", secure));
	}
	const body = session && {
		...(bearer && { token: session.token }),
		expiresAt: session.expiresAt,
	};
	return new Response(JSON.stringify({ success, ...(body && { session: body }) }), {
		status: 200,
		headers,
	});
}
