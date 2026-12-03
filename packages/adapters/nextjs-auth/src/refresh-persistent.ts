/** Server side refresh against a theAuth backend with persistent sessions. */

import "server-only";

import { cookies, headers } from "next/headers";
import { getConfigSecret } from "./config.js";
import { sessionCookieAttrs } from "./cookie-options.js";
import {
	clearAllAuthCookiesFromStore,
	clearSessionCache,
	getCsrfToken,
	getSessionToken,
} from "./cookies.js";
import { exchangeRememberToken, sessionWrites } from "./persistent.js";
import type { RefreshResult, ResolvedAuthConfig } from "./types.js";

export type PersistentRefresh =
	| { status: "ok"; result: RefreshResult }
	| { status: "ended" | "denied" | "unavailable" };

async function userAgent(): Promise<string | undefined> {
	try {
		return (await headers()).get("user-agent") ?? undefined;
	} catch {
		return undefined;
	}
}

export async function refreshPersistent<TUser>(
	config: ResolvedAuthConfig<TUser>,
): Promise<PersistentRefresh> {
	const store = await cookies();
	const rememberToken = store.get(config.cookies.refresh)?.value;
	const secret = getConfigSecret(config);
	if (!rememberToken || !secret) return { status: "ended" };
	// A rotation whose cookies cannot be saved (a Server Component) would strand the browser.
	try {
		store.set(config.cookies.cacheName, "", { ...sessionCookieAttrs(config), maxAge: 0 });
	} catch {
		return { status: "unavailable" };
	}
	const sessionToken = await getSessionToken(config);
	const agent = await userAgent();
	const exchange = await exchangeRememberToken(config, {
		rememberToken,
		...(sessionToken && { sessionToken }),
		...(agent && { userAgent: agent }),
	});
	if (exchange.status === "ended") {
		await clearAllAuthCookiesFromStore(config);
		return { status: "ended" };
	}
	if (exchange.status === "kept") {
		const csrfToken = await getCsrfToken(config);
		return sessionToken
			? { status: "ok", result: { accessToken: sessionToken, csrfToken } }
			: { status: "unavailable" };
	}
	if (exchange.status !== "rotated") return { status: exchange.status };
	const planned = await sessionWrites(config, secret, exchange.session);
	if (!planned) return { status: "unavailable" };
	for (const { name, value, options } of planned.writes) store.set(name, value, options);
	await clearSessionCache(config);
	return {
		status: "ok",
		result: {
			accessToken: exchange.session.access?.value ?? "",
			refreshToken: exchange.session.remember?.value,
			csrfToken: planned.csrfToken,
		},
	};
}
