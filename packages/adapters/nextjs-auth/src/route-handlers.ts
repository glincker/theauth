import "server-only";

import { cookies, headers as nextHeaders } from "next/headers";
import { clearAllAuthCookiesFromStore, getSessionToken } from "./cookies.js";
import { verifyCsrfRequest } from "./csrf-verify.js";
import { buildAuthHeaders } from "./headers.js";
import { fromApp } from "./persistent.js";
import { refreshSession } from "./refresh.js";
import { refreshPersistent } from "./refresh-persistent.js";
import type { ResolvedAuthConfig } from "./types.js";

const requestHeaders = async (): Promise<Headers> => new Headers(await nextHeaders());

/** The backend ends the device named by this cookie, even when the session has lapsed. */
async function rememberHeader<TUser>(config: ResolvedAuthConfig<TUser>): Promise<string> {
	if (!config.persistent) return "";
	const token = (await cookies()).get(config.cookies.refresh)?.value;
	return token ? `${config.persistent.rememberCookie}=${encodeURIComponent(token)}` : "";
}

/**
 * The CSRF token is bound to the access cookie, so once that lapsed only the origin can speak for
 * a remembered device.
 */
async function maySignOut<TUser>(
	config: ResolvedAuthConfig<TUser>,
	submitted: string | null | undefined,
	headers: () => Headers | Promise<Headers>,
): Promise<boolean> {
	if (await verifyCsrfRequest(config, submitted)) return true;
	if (!config.persistent || (await getSessionToken(config))) return false;
	if (!(await rememberHeader(config))) return false;
	return fromApp(config, await headers());
}

async function performSignOut<TUser>(config: ResolvedAuthConfig<TUser>): Promise<void> {
	// Best-effort backend logout. Local cookie clearing is the source of truth.
	try {
		const headers = await buildAuthHeaders(config, { withAuth: true, withCsrf: false });
		const cookie = await rememberHeader(config);
		if (cookie) headers.Cookie = cookie;
		await fetch(`${config.backendUrl}${config.endpoints.signOut}`, { method: "POST", headers });
	} catch {
		// Ignored, the local cookie clear is the critical part
	}
	await clearAllAuthCookiesFromStore(config);
}

/**
 * Returns a sign-out function that clears session cookies and best-effort logs out on the backend.
 * It is state changing, so it requires the signed CSRF token (the value of the CSRF cookie, which
 * client code can read) as its argument and returns `{ success: false }` without doing anything
 * when it is missing, forged, or from another session.
 * Wrap it in your own "use server" file. The adapter does not inline the directive, so it stays
 * safe to import from client module graphs.
 */
export function createSignOutHandler<TUser>(
	config: ResolvedAuthConfig<TUser>,
): (csrfToken?: string) => Promise<{ success: boolean }> {
	return async function signOut(csrfToken?: string): Promise<{ success: boolean }> {
		if (!(await maySignOut(config, csrfToken, requestHeaders))) return { success: false };
		await performSignOut(config);
		return { success: true };
	};
}

/**
 * Route Handler variant (`export const POST = createSignOutRouteHandler(config)`). Requires the
 * signed CSRF token in the `X-CSRF-Token` header, answers 403 otherwise.
 */
export function createSignOutRouteHandler<TUser>(
	config: ResolvedAuthConfig<TUser>,
): (req: Request) => Promise<Response> {
	return async function POST(req: Request): Promise<Response> {
		if (!(await maySignOut(config, req.headers.get("x-csrf-token"), () => req.headers))) {
			return Response.json({ success: false, error: "invalid_csrf_token" }, { status: 403 });
		}
		await performSignOut(config);
		return Response.json({ success: true });
	};
}

/**
 * Route Handler for a refresh the browser asks for (`export const POST = createRefreshRouteHandler(config)`),
 * when `persistent` is set or not. Only the app's own origin may call it. Answers 200, 401 when
 * the sign-in is over, 403 when refused, and 503 on an outage, which is not a sign-out.
 */
export function createRefreshRouteHandler<TUser>(
	config: ResolvedAuthConfig<TUser>,
): (req: Request) => Promise<Response> {
	return async function POST(req: Request): Promise<Response> {
		const reply = (status: number, error?: string) =>
			Response.json(
				{ success: !error, ...(error && { error }) },
				{ status, headers: { "Cache-Control": "no-store" } },
			);
		if (!fromApp(config, req.headers)) return reply(403, "csrf_origin_rejected");
		if (!config.persistent) {
			return (await refreshSession(config)) ? reply(200) : reply(401, "refresh_failed");
		}
		const outcome = await refreshPersistent(config);
		if (outcome.status === "ok") return reply(200);
		if (outcome.status === "ended") return reply(401, "session_ended");
		if (outcome.status === "denied") return reply(403, "refresh_denied");
		return reply(503, "refresh_unavailable");
	};
}

/** @deprecated Use createSignOutHandler instead. The inline "use server" directive breaks in client component graphs. */
export const createSignOutAction = createSignOutHandler;
