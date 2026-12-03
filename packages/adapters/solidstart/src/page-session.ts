/** Persistent sessions in server rendered pages. */

import type { RequestRefresh, TheAuth } from "@glinr/theauth";
import type { SolidStartInput } from "./adapter.js";
import { requestOf } from "./adapter.js";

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
 * Server side page gate: returns the request's session, or trades the remember cookie for a new one. Add the cookies to the response.
 * `success: false` with code `refresh_unavailable` is an outage, not a sign-out.
 *
 * @example
 * ```typescript
 * const gate = await refreshPageSession(auth, event);
 * if (!gate.success) return Response.redirect(new URL("/sign-in", requestOf(event).url));
 * return withSessionCookies(await render(gate.data.session), gate);
 * ```
 */
export function refreshPageSession(
	auth: TheAuth,
	input: SolidStartInput,
	options: PageSessionOptions = {},
): Promise<RequestRefresh> {
	return persistentSessions(auth).refreshFromRequest(requestOf(input), options);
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
