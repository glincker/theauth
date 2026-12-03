/** Persistent sessions in server rendered pages. */

import type { RequestRefresh, TheAuth } from "@glinr/theauth";
import type { Context } from "hono";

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
 * Server side page gate: returns the request's session, or trades the remember cookie for a new one. Cookies are written to the response.
 * Code later in this request should read `cookieHeader`.
 * `success: false` with code `refresh_unavailable` is an outage, not a sign-out.
 *
 * @example
 * ```typescript
 * app.get("/account", async (c) => {
 *   const gate = await refreshPageSession(auth, c);
 *   if (!gate.success) return c.redirect("/sign-in");
 *   return c.json({ userId: gate.data.session.userId });
 * });
 * ```
 */
export async function refreshPageSession(
	auth: TheAuth,
	c: Context,
	options: PageSessionOptions = {},
): Promise<RequestRefresh> {
	const result = await persistentSessions(auth).refreshFromRequest(c.req.raw, options);
	for (const cookie of result.setCookies) c.header("Set-Cookie", cookie, { append: true });
	return result;
}
