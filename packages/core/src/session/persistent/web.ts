/** Request and cookie handling shared by the routes, the capture wrapper and the public API. */

import type { TrustedProxyConfig } from "../../auth/client-ip.js";
import { resolveClientIp } from "../../auth/client-ip.js";
import { isSecureRequest } from "../../http/security-headers.js";
import { parseCookiesFromRequest, serializeCookie, serializeCookieDeletion } from "../cookie.js";
import type { PersistContext } from "./context.js";
import { mac, sameText } from "./token.js";

const INTENT_SECONDS = 600;

export interface PersistWeb {
	ctx: PersistContext;
	sessionCookieName: string;
	baseUrl: string | undefined;
	trustedProxy: TrustedProxyConfig | undefined;
}

export function readCookie(request: Request, name: string): string | null {
	return parseCookiesFromRequest(request)[name] || null;
}

export const rememberTokenOf = (web: PersistWeb, request: Request): string | null =>
	readCookie(request, web.ctx.config.cookieName);

export function clientDetails(web: PersistWeb, request: Request) {
	return {
		userAgent: request.headers.get("user-agent") ?? "",
		ip: resolveClientIp(request, web.trustedProxy) ?? "",
	};
}

const cookieBase = (web: PersistWeb, request: Request | undefined) => ({
	...(request && { request }),
	...(web.trustedProxy && { trustProxy: web.trustedProxy }),
	httpOnly: true,
	sameSite: "lax" as const,
});

/** Expiry comes from stored times only (no Max-Age), so parallel refreshes write identical cookies. */
export function rememberCookie(
	web: PersistWeb,
	request: Request | undefined,
	token: string,
	expires: Date,
): string {
	return serializeCookie(web.ctx.config.cookieName, token, {
		...cookieBase(web, request),
		expires,
	});
}

export function sessionCookie(
	web: PersistWeb,
	request: Request,
	token: string,
	expires: Date,
): string {
	return serializeCookie(web.sessionCookieName, token, { ...cookieBase(web, request), expires });
}

export const clearRememberCookie = (web: PersistWeb, request: Request): string =>
	serializeCookieDeletion(web.ctx.config.cookieName, cookieBase(web, request));

export const clearSessionCookie = (web: PersistWeb, request: Request): string =>
	serializeCookieDeletion(web.sessionCookieName, cookieBase(web, request));

const intentInput = (expires: string, flow: string): string => `intent|${expires}|${flow}`;

/**
 * Carries the remember choice across a round trip, bound to `flow` so it cannot serve another one.
 * Signed, short lived and not a credential.
 */
export async function intentCookie(
	web: PersistWeb,
	request: Request,
	basePath: string,
	flow: string,
): Promise<string> {
	const expires = String(web.ctx.clock() + INTENT_SECONDS);
	const value = `${expires}.${await mac(web.ctx.config.secret, intentInput(expires, flow))}`;
	return serializeCookie(web.ctx.config.intentCookieName, value, {
		...cookieBase(web, request),
		path: basePath || "/",
		maxAge: INTENT_SECONDS,
	});
}

export const clearIntentCookie = (web: PersistWeb, request: Request, basePath: string): string =>
	serializeCookieDeletion(web.ctx.config.intentCookieName, {
		...cookieBase(web, request),
		path: basePath || "/",
	});

export async function intentValid(
	web: PersistWeb,
	request: Request,
	flow: string,
): Promise<boolean> {
	const value = readCookie(request, web.ctx.config.intentCookieName);
	const [expires, signature] = value?.split(".") ?? [];
	if (!expires || !signature || !(Number(expires) > web.ctx.clock())) return false;
	for (const secret of [web.ctx.config.secret, ...web.ctx.config.previousSecrets]) {
		if (sameText(await mac(secret, intentInput(expires, flow)), signature)) return true;
	}
	return false;
}

function originOf(value: string | null | undefined): string | null {
	if (!value) return null;
	try {
		const origin = new URL(value).origin;
		return origin === "null" ? null : origin;
	} catch {
		return null;
	}
}

/**
 * A trusted Origin or Referer, else `Sec-Fetch-Site: same-origin`. Stricter than the general
 * cross-site check and independent of it, because a remember cookie alone can mint a session.
 */
export function strictOriginAllowed(
	web: PersistWeb,
	request: Request,
	trustedOrigins: readonly string[] = [],
): boolean {
	const claimed = request.headers.get("origin") ?? request.headers.get("referer");
	if (claimed === null) return request.headers.get("sec-fetch-site") === "same-origin";
	const origin = originOf(claimed);
	if (!origin) return false;
	return [web.baseUrl, request.url, ...trustedOrigins].some((t) => originOf(t) === origin);
}

/** Plain http is refused only when the deployment is configured for https cookies. */
export function insecureTransport(web: PersistWeb, request: Request): boolean {
	return (web.baseUrl ?? "").startsWith("https://") && !isSecureRequest(request, web.trustedProxy);
}

/** Appends cookies, copying the response because redirect headers are immutable. */
export function withCookies(response: Response, cookies: readonly string[]): Response {
	if (cookies.length === 0) return response;
	const headers = new Headers(response.headers);
	for (const cookie of cookies) headers.append("Set-Cookie", cookie);
	return new Response(response.body, {
		status: response.status,
		statusText: response.statusText,
		headers,
	});
}
