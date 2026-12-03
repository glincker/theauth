/**
 * Resolve the signed-in user of a request from its session token (Bearer header or session cookie).
 * Headless handlers use it so they act on the session's user and never on a user id the client sent.
 */

import { extractToken } from "../plugin/helpers.js";
import type { Session, SessionManager } from "../session/session.js";

/** The validated session, or null when there is no session manager, no token or an invalid one. */
export async function requestSession(
	request: Request,
	sessionManager: SessionManager | null | undefined,
): Promise<Session | null> {
	if (!sessionManager) return null;
	const token = extractToken(request, sessionManager.cookieName);
	if (!token) return null;
	try {
		return await sessionManager.validate(token);
	} catch {
		return null;
	}
}

/** The user id of the validated session, or null. */
export async function sessionUserId(
	request: Request,
	sessionManager: SessionManager | null | undefined,
): Promise<string | null> {
	return (await requestSession(request, sessionManager))?.userId ?? null;
}

/** Impersonation sessions are short lived: they must not reach anything that mints more access. */
export function isImpersonation(session: Session): boolean {
	return session.metadata?.sessionType === "impersonation";
}

export async function isImpersonationRequest(
	request: Request,
	sessionManager: SessionManager | null | undefined,
): Promise<boolean> {
	const session = await requestSession(request, sessionManager);
	return session !== null && isImpersonation(session);
}
