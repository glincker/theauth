/** Persistent sessions in route handlers and middleware running on Node.js. */

import type { RequestRefresh, TheAuth } from "@glinr/theauth";

export interface PageSessionOptions {
	/** Origins besides `baseUrl` and the request URL that a POST gate may come from. */
	trustedOrigins?: string[];
}

function persistentSessions(auth: TheAuth) {
	if (!auth.persistentSessions) {
		throw new Error("theauth: refreshPageSession needs auth.session.persistent to be set");
	}
	return auth.persistentSessions;
}

/**
 * Server side page gate: returns the request's session, or trades the remember cookie for a new one. A Server Component cannot set cookies, so call it
 * from middleware or a route handler.
 * `success: false` with code `refresh_unavailable` is an outage, not a sign-out.
 *
 * @example
 * ```typescript
 * export async function GET(request: Request) {
 *   const gate = await refreshPageSession(auth, request);
 *   if (!gate.success) return Response.redirect(new URL("/sign-in", request.url));
 *   return withSessionCookies(Response.json({ userId: gate.data.session.userId }), gate);
 * }
 * ```
 */
export function refreshPageSession(
	auth: TheAuth,
	request: Request,
	options: PageSessionOptions = {},
): Promise<RequestRefresh> {
	return persistentSessions(auth).refreshFromRequest(request, options);
}

/** `response` with the gate's cookies appended. Copies it, because redirect headers are immutable. */
export function withSessionCookies(response: Response, gate: RequestRefresh): Response {
	if (gate.setCookies.length === 0) return response;
	const headers = new Headers(response.headers);
	for (const cookie of gate.setCookies) headers.append("Set-Cookie", cookie);
	return new Response(response.body, {
		status: response.status,
		statusText: response.statusText,
		headers,
	});
}
