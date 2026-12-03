/** Persistent sessions in server rendered pages. */

import type { RequestRefresh, TheAuth } from "@glinr/theauth";
import { toWebRequest } from "@glinr/theauth/http";
import type { Request, Response } from "express";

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

/**
 * Server side page gate: returns the request's session, or trades the remember cookie for a new one. Cookies are written to the response and the request's `Cookie` header is updated.
 * `success: false` with code `refresh_unavailable` is an outage, not a sign-out.
 *
 * @example
 * ```typescript
 * // In a controller method taking @Req() req and @Res({ passthrough: true }) res
 * app.get("/account", async (req, res) => {
 *   const gate = await refreshPageSession(auth, req, res);
 *   if (!gate.success) return res.redirect("/sign-in");
 *   res.render("account", { userId: gate.data.session.userId });
 * });
 * ```
 */
export async function refreshPageSession(
	auth: TheAuth,
	req: Request,
	res: Response,
	options: PageSessionOptions = {},
): Promise<RequestRefresh> {
	const sessions = persistentSessions(auth);
	// Head only: a posted body stays readable for the route.
	const web = await toWebRequest(req, {
		trustProxy: options.trustProxy === true,
		skipBody: true,
	});
	const result = await sessions.refreshFromRequest(web, options);
	for (const cookie of result.setCookies) res.append("Set-Cookie", cookie);
	if (result.setCookies.length > 0) req.headers.cookie = result.cookieHeader;
	return result;
}
