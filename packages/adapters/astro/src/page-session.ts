/** Persistent sessions in server rendered pages. */

import type { RequestRefresh, TheAuth } from "@glinr/theauth";
import type { APIContext } from "astro";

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
 * Server side page gate: returns the request's session, or trades the remember cookie for a new one. Cookies are written through the framework's
 * cookie jar. Code that reads the raw request header should read `cookieHeader` instead.
 * `success: false` with code `refresh_unavailable` is an outage, not a sign-out.
 *
 * @example
 * ```typescript
 * // In a page's frontmatter or middleware
 * const gate = await refreshPageSession(auth, Astro);
 * if (!gate.success) return Astro.redirect("/sign-in");
 * ```
 */
export async function refreshPageSession(
	auth: TheAuth,
	event: Pick<APIContext, "request" | "cookies">,
	options: PageSessionOptions = {},
): Promise<RequestRefresh> {
	const result = await persistentSessions(auth).refreshFromRequest(event.request, options);
	for (const { name, value, ...attributes } of result.cookies) {
		event.cookies.set(name, value, attributes);
	}
	return result;
}
