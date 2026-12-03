/** Carries a theAuth backend sign-in, remember cookie included, into the adapter's cookies. */

import "server-only";

import { cookies } from "next/headers";
import type { NextResponse } from "next/server";
import { getConfigSecret } from "./config.js";
import { clearSessionCache } from "./cookies.js";
import { backendSession, sessionWrites } from "./persistent.js";
import type { ResolvedAuthConfig } from "./types.js";

async function writesFor<TUser>(config: ResolvedAuthConfig<TUser>, backend: Response) {
	if (!config.persistent) {
		throw new Error("[theauth-nextjs-auth] set `persistent` in createAuthConfig first");
	}
	const secret = getConfigSecret(config);
	if (!secret) throw new Error("[theauth-nextjs-auth] config was not created by createAuthConfig");
	// Redirect sign-ins (OAuth callbacks) carry their cookies on a 302.
	if (backend.status >= 400) return null;
	return sessionWrites(config, secret, backendSession(config, backend), { replace: true });
}

/**
 * For route handlers: copies the session (and remember token, when the sign-in sent `remember`)
 * from the backend's sign-in response onto `response`. Returns the CSRF token, or null when the
 * backend response carries no session.
 */
export async function setSessionCookiesFromBackend<TUser>(
	response: NextResponse,
	backend: Response,
	config: ResolvedAuthConfig<TUser>,
): Promise<string | null> {
	const planned = await writesFor(config, backend);
	if (!planned) return null;
	for (const { name, value, options } of planned.writes) response.cookies.set(name, value, options);
	return planned.csrfToken;
}

/** The same for server actions, writing through the `cookies()` store. */
export async function adoptBackendSession<TUser>(
	config: ResolvedAuthConfig<TUser>,
	backend: Response,
): Promise<string | null> {
	const planned = await writesFor(config, backend);
	if (!planned) return null;
	const store = await cookies();
	for (const { name, value, options } of planned.writes) store.set(name, value, options);
	await clearSessionCache(config);
	return planned.csrfToken;
}
