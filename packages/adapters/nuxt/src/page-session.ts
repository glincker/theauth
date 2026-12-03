/** Persistent sessions in server rendered pages. */

import type { RequestRefresh, TheAuth } from "@glinr/theauth";
import type { H3Event } from "h3";
import { appendResponseHeader, getRequestHeaders, getRequestURL } from "h3";

export interface PageSessionOptions {
	/** Origins besides `baseUrl` and the request URL that a POST gate may come from. */
	trustedOrigins?: string[];
	/** Believe `X-Forwarded-Proto` and `X-Forwarded-Host`. Set it behind a TLS terminating proxy. */
	trustProxy?: boolean;
}

function persistentSessions(auth: TheAuth) {
	if (!auth.persistentSessions) {
		throw new Error("theauth: refreshPageSession needs auth.session.persistent to be set");
	}
	return auth.persistentSessions;
}

/** The request without its body, which stays readable for the route. */
function headOf(event: H3Event, trustProxy: boolean): Request {
	const url = getRequestURL(event, { xForwardedHost: trustProxy, xForwardedProto: trustProxy });
	const headers = new Headers();
	for (const [name, value] of Object.entries(getRequestHeaders(event))) {
		if (value !== undefined && !name.startsWith(":")) headers.set(name, value);
	}
	return new Request(url, { method: event.method, headers });
}

/**
 * Server side page gate: returns the request's session, or trades the remember cookie for a new one. Cookies are written to the response and the request's `Cookie` header is updated.
 * `success: false` with code `refresh_unavailable` is an outage, not a sign-out.
 *
 * @example
 * ```typescript
 * export default defineEventHandler(async (event) => {
 *   const gate = await refreshPageSession(auth, event);
 *   if (!gate.success) return sendRedirect(event, "/sign-in");
 * });
 * ```
 */
export async function refreshPageSession(
	auth: TheAuth,
	event: H3Event,
	options: PageSessionOptions = {},
): Promise<RequestRefresh> {
	const sessions = persistentSessions(auth);
	const request = headOf(event, options.trustProxy === true);
	const result = await sessions.refreshFromRequest(request, options);
	for (const cookie of result.setCookies) appendResponseHeader(event, "set-cookie", cookie);
	if (result.setCookies.length > 0) event.node.req.headers.cookie = result.cookieHeader;
	return result;
}
