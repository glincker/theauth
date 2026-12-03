/** Refreshing from a request's cookies, for the refresh route and server side page gates. */

import type { Result } from "../../mcp/types.js";
import type { Session } from "../session.js";
import { cookieHeaderAfter, parseSetCookie } from "./page-cookies.js";
import { refreshSession, refused } from "./refresh.js";
import type { PersistentRefreshOutcome, RequestRefresh } from "./types.js";
import type { PersistWeb } from "./web.js";
import {
	clearRememberCookie,
	clearSessionCookie,
	clientDetails,
	insecureTransport,
	readCookie,
	rememberCookie,
	rememberTokenOf,
	sessionCookie,
	strictOriginAllowed,
} from "./web.js";

export async function refreshFromCookies(
	web: PersistWeb,
	request: Request,
): Promise<{ result: Result<PersistentRefreshOutcome>; setCookies: string[] }> {
	const rememberToken = rememberTokenOf(web, request);
	const sessionToken = readCookie(request, web.sessionCookieName);
	const result = rememberToken
		? await refreshSession(web.ctx, {
				rememberToken,
				...(sessionToken && { sessionToken }),
				...clientDetails(web, request),
			})
		: refused("remember_invalid");
	const setCookies: string[] = [];
	if (!result.success) {
		const { code } = result.error;
		// Denied and unavailable keep the cookie: the device may still be fine.
		if (code !== "refresh_denied" && code !== "refresh_unavailable") {
			setCookies.push(clearRememberCookie(web, request));
		}
		if (code === "remember_reused") setCookies.push(clearSessionCookie(web, request));
		return { result, setCookies };
	}
	const data = result.data;
	if (data.rotated && data.sessionToken && data.rememberToken) {
		setCookies.push(
			sessionCookie(web, request, data.sessionToken, data.session.expiresAt),
			rememberCookie(web, request, data.rememberToken, data.rememberExpiresAt),
		);
	}
	return { result, setCookies };
}

type GateOutcome = Result<{ session: Session; rotated: boolean }> & { setCookies: string[] };

export async function refreshFromRequest(
	web: PersistWeb,
	request: Request,
	options: { trustedOrigins?: string[] } = {},
): Promise<RequestRefresh> {
	const outcome = await gateRequest(web, request, options);
	const cookies = outcome.setCookies.map(parseSetCookie);
	return { ...outcome, cookies, cookieHeader: cookieHeaderAfter(request, cookies) };
}

async function gateRequest(
	web: PersistWeb,
	request: Request,
	options: { trustedOrigins?: string[] },
): Promise<GateOutcome> {
	const token = readCookie(request, web.sessionCookieName);
	if (token) {
		const session = await web.ctx
			.sessions()
			.validate(token)
			.catch(() => null);
		if (session) return { success: true, data: { session, rotated: false }, setCookies: [] };
	}
	const safe = request.method === "GET" || request.method === "HEAD";
	// A cross-site navigation may carry the Lax remember cookie: it must not rotate tokens.
	const site = request.headers.get("sec-fetch-site")?.toLowerCase();
	const allowed = safe
		? site === undefined || site === "none" || site === "same-origin"
		: strictOriginAllowed(web, request, options.trustedOrigins);
	if (!allowed || insecureTransport(web, request)) {
		return { ...refused("refresh_denied"), setCookies: [] };
	}
	const { result, setCookies } = await refreshFromCookies(web, request);
	if (!result.success) return { ...result, setCookies };
	const { session, rotated } = result.data;
	return { success: true, data: { session, rotated }, setCookies };
}
