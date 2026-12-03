/**
 * The cookie protocol of a theAuth backend with persistent sessions. Edge safe: the middleware
 * and the server helpers share it.
 */

import { sessionCookieAttrs } from "./cookie-options.js";
import { createCsrfToken } from "./csrf.js";
import { createSessionMarker } from "./session-marker.js";
import type { ResolvedAuthConfig } from "./types.js";

export interface BackendCookie {
	value: string;
	/** Seconds from now, or undefined for a browser session cookie. */
	maxAge: number | undefined;
}

export interface BackendSession {
	access: BackendCookie | null;
	/** Null when the backend sent none. An empty value is a deletion. */
	remember: BackendCookie | null;
}

function lifetime(attributes: string[]): number | undefined {
	const found = new Map(
		attributes.map((attribute) => {
			const [key = "", ...rest] = attribute.trim().split("=");
			return [key.toLowerCase(), rest.join("=")] as const;
		}),
	);
	const maxAge = found.get("max-age");
	if (maxAge !== undefined) return Math.max(0, Number(maxAge));
	const expires = Date.parse(found.get("expires") ?? "");
	if (Number.isNaN(expires)) return undefined;
	return Math.max(0, Math.floor((expires - Date.now()) / 1000));
}

function readCookie(response: Response, name: string): BackendCookie | null {
	for (const header of response.headers.getSetCookie()) {
		const [pair = "", ...attributes] = header.split(";");
		if (!pair.startsWith(`${name}=`)) continue;
		const raw = pair.slice(name.length + 1);
		let value = raw;
		try {
			value = decodeURIComponent(raw);
		} catch {}
		return { value, maxAge: lifetime(attributes) };
	}
	return null;
}

export function backendSession<TUser>(
	config: ResolvedAuthConfig<TUser>,
	response: Response,
): BackendSession {
	const names = config.persistent;
	if (!names) return { access: null, remember: null };
	return {
		access: readCookie(response, names.sessionCookie),
		remember: readCookie(response, names.rememberCookie),
	};
}

export interface CookieWrite {
	name: string;
	value: string;
	options: ReturnType<typeof sessionCookieAttrs>;
}

/**
 * The adapter cookies for a backend session. A fresh sign-in (`replace`) without a remember
 * cookie also drops the one stored for an earlier sign-in.
 */
export async function sessionWrites<TUser>(
	config: ResolvedAuthConfig<TUser>,
	secret: string,
	session: BackendSession,
	{ https = false, replace = false } = {},
): Promise<{ writes: CookieWrite[]; csrfToken: string } | null> {
	const { access, remember } = session;
	if (!access?.value) return null;
	const attrs = sessionCookieAttrs(config, https);
	const options = { ...attrs, maxAge: access.maxAge ?? attrs.maxAge };
	const csrfToken = await createCsrfToken(secret, access.value);
	const writes: CookieWrite[] = [
		{ name: config.cookies.sessionName, value: access.value, options },
		{
			name: config.cookies.markerName,
			value: await createSessionMarker(secret, access.value),
			options,
		},
		{ name: config.cookies.csrfName, value: csrfToken, options: { ...options, httpOnly: false } },
	];
	if (remember?.value) {
		writes.push({
			name: config.cookies.refresh,
			value: remember.value,
			options: { ...attrs, maxAge: remember.maxAge ?? attrs.maxAge },
		});
	} else if (replace) {
		writes.push({ name: config.cookies.refresh, value: "", options: { ...attrs, maxAge: 0 } });
	}
	return { writes, csrfToken };
}

export type Exchange =
	| { status: "rotated"; session: BackendSession }
	/** The session is still live: keep every cookie. */
	| { status: "kept" }
	/** The device is over. `reused` also ends the current session. */
	| { status: "ended"; reused: boolean }
	| { status: "denied" }
	/** An outage or a rate limit. Never a reason to sign out. */
	| { status: "unavailable" };

export interface ExchangeInput {
	rememberToken: string;
	sessionToken?: string;
	userAgent?: string;
}

export async function exchangeRememberToken<TUser>(
	config: ResolvedAuthConfig<TUser>,
	input: ExchangeInput,
	signal?: AbortSignal,
): Promise<Exchange> {
	const names = config.persistent;
	if (!names) return { status: "unavailable" };
	const cookie = [
		`${names.rememberCookie}=${encodeURIComponent(input.rememberToken)}`,
		...(input.sessionToken
			? [`${names.sessionCookie}=${encodeURIComponent(input.sessionToken)}`]
			: []),
	].join("; ");
	try {
		const response = await fetch(`${config.backendUrl}${config.endpoints.refresh}`, {
			method: "POST",
			headers: {
				Accept: "application/json",
				Cookie: cookie,
				Origin: config.appUrl,
				"X-Client-Origin": config.appUrl,
				...(input.userAgent && { "User-Agent": input.userAgent }),
				...(config.tenantDomain && { "X-Tenant-Domain": config.tenantDomain }),
			},
			cache: "no-store",
			...(signal && { signal }),
		});
		const body = (await response.json().catch(() => null)) as {
			rotated?: unknown;
			error?: { code?: unknown };
		} | null;
		const code = body?.error?.code;
		if (response.status === 401) return { status: "ended", reused: code === "remember_reused" };
		if (code === "refresh_denied") return { status: "denied" };
		if (!response.ok) return { status: "unavailable" };
		if (body?.rotated !== true) return { status: "kept" };
		const session = backendSession(config, response);
		return session.access?.value ? { status: "rotated", session } : { status: "unavailable" };
	} catch {
		return { status: "unavailable" };
	}
}

/** True when the browser says the app itself sent the request. */
export function fromApp<TUser>(config: ResolvedAuthConfig<TUser>, headers: Headers): boolean {
	const origin = headers.get("origin");
	if (origin === null) return headers.get("sec-fetch-site") === "same-origin";
	try {
		return new URL(origin).origin === new URL(config.appUrl).origin;
	} catch {
		return false;
	}
}
