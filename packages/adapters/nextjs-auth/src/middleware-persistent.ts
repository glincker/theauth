/**
 * The page gate when the backend runs persistent sessions. Rotates only for page navigations of
 * the app itself, never for API routes or subresources. Edge safe.
 */

import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { getConfigSecret } from "./config.js";
import { isHttpsForwarded, readAuthCookie, sessionCookieAttrs } from "./cookie-options.js";
import { isTokenExpiring } from "./jwt.js";
import type { CookieWrite, Exchange } from "./persistent.js";
import { exchangeRememberToken, sessionWrites } from "./persistent.js";
import { verifySessionMarker } from "./session-marker.js";
import type { ResolvedAuthConfig } from "./types.js";

export interface GateRoutes {
	isProtected: (pathname: string) => boolean;
	signIn: (req: NextRequest) => NextResponse;
	timeoutMs: number;
}

/** A Lax cookie also travels on cross-site navigations, which must not rotate tokens. */
function mayRotate(req: NextRequest): boolean {
	if (req.method !== "GET" && req.method !== "HEAD") return false;
	if (req.nextUrl.pathname === "/api" || req.nextUrl.pathname.startsWith("/api/")) return false;
	const site = req.headers.get("sec-fetch-site");
	if (site !== null && site !== "none" && site !== "same-origin") return false;
	const dest = req.headers.get("sec-fetch-dest");
	// Client side navigations fetch the page with an empty destination and the RSC header.
	return dest === null || dest === "document" || req.headers.has("rsc");
}

async function exchangeWithin<TUser>(
	config: ResolvedAuthConfig<TUser>,
	req: NextRequest,
	tokens: { rememberToken: string; sessionToken: string },
	timeoutMs: number,
): Promise<Exchange> {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);
	const agent = req.headers.get("user-agent");
	try {
		return await exchangeRememberToken(
			config,
			{
				rememberToken: tokens.rememberToken,
				...(tokens.sessionToken && { sessionToken: tokens.sessionToken }),
				...(agent && { userAgent: agent }),
			},
			controller.signal,
		);
	} finally {
		clearTimeout(timer);
	}
}

/** Continues to the page, showing it the cookies the browser is about to receive. */
function proceed(req: NextRequest, writes: CookieWrite[]): NextResponse {
	for (const { name, value } of writes) {
		if (value) req.cookies.set(name, value);
		else req.cookies.delete(name);
	}
	const headers = new Headers(req.headers);
	headers.set("x-pathname", req.nextUrl.pathname);
	return NextResponse.next({ request: { headers } });
}

export async function persistentGate<TUser>(
	config: ResolvedAuthConfig<TUser>,
	req: NextRequest,
	routes: GateRoutes,
): Promise<NextResponse> {
	const secret = getConfigSecret(config);
	const get = (name: string) => req.cookies.get(name)?.value;
	const raw = readAuthCookie(get, config, "token");
	const trusted =
		secret && raw && (await verifySessionMarker(secret, raw, readAuthCookie(get, config, "gate")));
	const sessionToken = trusted ? raw : "";
	const rememberToken = get(config.cookies.refresh) ?? "";
	const https =
		req.nextUrl.protocol === "https:" || isHttpsForwarded(req.headers.get("x-forwarded-proto"));
	const expired = { ...sessionCookieAttrs(config, https), maxAge: 0 };

	let signedIn = Boolean(sessionToken);
	let outage = false;
	let writes: CookieWrite[] = [];
	const stale = !sessionToken || isTokenExpiring(sessionToken, config.expiryRefreshBufferS);
	if (secret && rememberToken && stale && mayRotate(req)) {
		const exchange = await exchangeWithin(
			config,
			req,
			{ rememberToken, sessionToken },
			routes.timeoutMs,
		);
		if (exchange.status === "rotated") {
			const planned = await sessionWrites(config, secret, exchange.session, { https });
			writes = planned?.writes ?? [];
			signedIn = writes.length > 0;
		} else if (exchange.status === "ended") {
			writes = [{ name: config.cookies.refresh, value: "", options: expired }];
			if (exchange.reused) {
				writes.push({ name: config.cookies.sessionName, value: "", options: expired });
				signedIn = false;
			}
		} else if (exchange.status === "denied") {
			signedIn = Boolean(sessionToken) && !isTokenExpiring(sessionToken, 0);
		} else {
			outage = !signedIn;
		}
	}

	const isProtected = routes.isProtected(req.nextUrl.pathname);
	if (isProtected && !signedIn && outage) {
		return new NextResponse("Sign-in is temporarily unavailable", {
			status: 503,
			headers: { "Retry-After": "5", "Cache-Control": "no-store" },
		});
	}
	const response = isProtected && !signedIn ? routes.signIn(req) : proceed(req, writes);
	for (const { name, value, options } of writes) response.cookies.set(name, value, options);
	return response;
}
