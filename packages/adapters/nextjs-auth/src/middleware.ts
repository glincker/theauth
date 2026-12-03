/**
 * Edge-runtime safe middleware factory. Must not import `server-only` or `next/headers`:
 * cookies are read from NextRequest directly.
 */

import type { NextRequest, NextResponse as NextResponseType } from "next/server";
import { NextResponse } from "next/server";
import { getConfigSecret } from "./config.js";
import {
	isHttpsForwarded,
	REFRESH_MAX_AGE_S,
	readAuthCookie,
	sessionCookieAttrs,
} from "./cookie-options.js";
import { createCsrfToken } from "./csrf.js";
import { isTokenExpiring } from "./jwt.js";
import { persistentGate } from "./middleware-persistent.js";
import { safeRedirectPath } from "./safe-redirect.js";
import { createSessionMarker, verifySessionMarker } from "./session-marker.js";
import type { ResolvedAuthConfig } from "./types.js";

export { createAuthConfig } from "./config.js";
export { readJwtExp } from "./jwt.js";
export { safeRedirectPath } from "./safe-redirect.js";
export type { AuthConfig, AuthSession, DefaultUser, ResolvedAuthConfig } from "./types.js";

interface MiddlewareOptions {
	/**
	 * Paths that require authentication. On these paths, if the session cannot
	 * be established after a refresh attempt, the user is redirected to signInPath.
	 * Supports simple prefix matching: "/app" matches "/app", "/app/dashboard", etc.
	 */
	protectedPaths?: string[];
	/**
	 * Path to redirect to when authentication is required. Default: "/signin".
	 * The original path is appended as `?next=<path>`.
	 */
	signInPath?: string;
	/**
	 * Maximum milliseconds to wait for a refresh request before letting the
	 * request through unauthenticated. Default: 4000.
	 */
	refreshTimeoutMs?: number;
}

interface RefreshTokenResponse {
	accessToken?: string;
	refreshToken?: string;
}

/**
 * Middleware factory. Wraps a Next.js middleware with:
 * 1. x-pathname header forwarding (for layouts to build ?next= redirects).
 * 2. Proactive JWT refresh when the access token is missing or expiring.
 * 3. Protected-path redirect to signInPath when auth cannot be established.
 *
 * @example
 * ```ts
 * // middleware.ts (project root)
 * import { withAuth } from "@glinr/theauth-nextjs-auth/middleware";
 * import { authConfig } from "@/lib/auth/config";
 *
 * export default withAuth(authConfig, {
 *   protectedPaths: ["/app"],
 *   signInPath: "/signin",
 * });
 *
 * export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };
 * ```
 */
export function withAuth<TUser>(
	config: ResolvedAuthConfig<TUser>,
	options: MiddlewareOptions = {},
): (req: NextRequest) => Promise<NextResponseType> {
	const { protectedPaths = [], signInPath = "/signin", refreshTimeoutMs = 4000 } = options;

	if (!signInPath.startsWith("/") || signInPath.startsWith("//") || signInPath.includes("\\")) {
		throw new Error(
			'[theauth-nextjs-auth] signInPath must be a same-origin path such as "/signin".',
		);
	}

	const isProtected = (pathname: string): boolean =>
		protectedPaths.some((p) => pathname === p || pathname.startsWith(`${p}/`));
	const toSignIn = (req: NextRequest): NextResponseType => {
		const signInUrl = req.nextUrl.clone();
		signInUrl.pathname = signInPath;
		const next = safeRedirectPath(req.nextUrl.pathname + req.nextUrl.search, "/");
		signInUrl.searchParams.set("next", next);
		return NextResponse.redirect(signInUrl, { status: 307 });
	};

	return async function authMiddleware(req: NextRequest): Promise<NextResponseType> {
		if (config.persistent) {
			const routes = { isProtected, signIn: toSignIn, timeoutMs: refreshTimeoutMs };
			return persistentGate(config, req, routes);
		}
		const pathname = req.nextUrl.pathname;

		// Forward pathname so RSCs can construct next= redirect URLs.
		const reqHeaders = new Headers(req.headers);
		reqHeaders.set("x-pathname", pathname);

		const response = NextResponse.next({ request: { headers: reqHeaders } });

		const secret = getConfigSecret(config);
		const get = (name: string) => req.cookies.get(name)?.value;
		const rawToken = readAuthCookie(get, config, "token");
		// The gate only trusts a token this server issued: the marker is an HMAC of the token under
		// a key derived from the secret, so an arbitrary cookie value fails and is treated as absent.
		const accessToken =
			secret &&
			rawToken &&
			(await verifySessionMarker(secret, rawToken, readAuthCookie(get, config, "gate")))
				? rawToken
				: "";
		const refreshToken = req.cookies.get(config.cookies.refresh)?.value;

		const needsRefresh = !accessToken || isTokenExpiring(accessToken, config.expiryRefreshBufferS);

		// Optimistically treat an existing token (even an expiring one) as valid until refresh is
		// confirmed, so transient refresh failures do not bounce users to /signin during the grace window.
		let hasValidSession = Boolean(accessToken);

		if (needsRefresh && refreshToken) {
			const refreshed = await _tryRefresh(config, refreshToken, refreshTimeoutMs, secret);
			if (refreshed) {
				hasValidSession = true;
				await _writeSessionCookies(
					response,
					refreshed,
					config,
					req.nextUrl.protocol === "https:" ||
						isHttpsForwarded(req.headers.get("x-forwarded-proto")),
				);
			} else if (!accessToken) {
				// No existing token at all AND refresh failed → definitely unauthenticated.
				hasValidSession = false;
			}
			// If we had a (possibly expiring) token and refresh failed, keep
			// hasValidSession=true and let the backend validate it downstream.
		}

		if (!hasValidSession && isProtected(pathname)) return toSignIn(req);

		return response;
	};
}

async function _tryRefresh<TUser>(
	config: ResolvedAuthConfig<TUser>,
	refreshToken: string,
	timeoutMs: number,
	secret: string | undefined,
): Promise<{ accessToken: string; refreshToken?: string; csrfToken: string } | null> {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);

	try {
		const res = await fetch(`${config.backendUrl}${config.endpoints.refresh}`, {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Accept: "application/json",
				Origin: config.appUrl,
				"X-Client-Origin": config.appUrl,
				...(config.tenantDomain ? { "X-Tenant-Domain": config.tenantDomain } : {}),
			},
			body: JSON.stringify({ refreshToken }),
			signal: controller.signal,
		});

		clearTimeout(timer);
		if (!res.ok) return null;

		const data = (await res.json()) as RefreshTokenResponse;
		if (!data.accessToken || !secret) return null;

		return {
			accessToken: data.accessToken,
			refreshToken: data.refreshToken,
			csrfToken: await createCsrfToken(secret, data.accessToken),
		};
	} catch {
		clearTimeout(timer);
		return null;
	}
}

async function _writeSessionCookies<TUser>(
	response: NextResponseType,
	tokens: { accessToken: string; refreshToken?: string; csrfToken: string },
	config: ResolvedAuthConfig<TUser>,
	https: boolean,
): Promise<void> {
	const sessionOpts = sessionCookieAttrs(config, https);

	response.cookies.set(config.cookies.sessionName, tokens.accessToken, sessionOpts);
	const secret = getConfigSecret(config);
	if (secret) {
		response.cookies.set(
			config.cookies.markerName,
			await createSessionMarker(secret, tokens.accessToken),
			sessionOpts,
		);
	}
	response.cookies.set(config.cookies.csrfName, tokens.csrfToken, {
		...sessionOpts,
		httpOnly: false,
	});

	if (tokens.refreshToken) {
		response.cookies.set(config.cookies.refresh, tokens.refreshToken, {
			...sessionOpts,
			maxAge: REFRESH_MAX_AGE_S,
		});
	}
}
