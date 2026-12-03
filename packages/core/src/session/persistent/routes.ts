/** The routes persistent sessions adds under the core auth routes. */

import { createRateLimiter } from "../../auth/rate-limiter.js";
import type { Result, TheAuthError } from "../../mcp/types.js";
import { extractToken } from "../../plugin/helpers.js";
import type { EndpointContext, PluginEndpoint } from "../../plugin/types.js";
import type { SecondaryStorage } from "../../storage/types.js";
import type { Session } from "../session.js";
import { forgetOwned, listFamilies, renameFamily, revokeOwned } from "./manage.js";
import { refreshFromCookies } from "./request.js";
import { parseToken } from "./token.js";
import type { RefreshErrorCode } from "./types.js";
import type { PersistWeb } from "./web.js";
import {
	clearRememberCookie,
	clearSessionCookie,
	clientDetails,
	insecureTransport,
	rememberTokenOf,
	strictOriginAllowed,
	withCookies,
} from "./web.js";

const REFRESH_STATUS: Record<RefreshErrorCode, number> = {
	remember_invalid: 401,
	remember_expired: 401,
	remember_reused: 401,
	refresh_denied: 403,
	refresh_unavailable: 503,
};

function reply(
	status: number,
	body: unknown,
	cookies: string[] = [],
	headers: Record<string, string> = {},
): Response {
	const response = new Response(body === null ? null : JSON.stringify(body), {
		status,
		headers: {
			...(body !== null && { "Content-Type": "application/json" }),
			"Cache-Control": "no-store",
			...headers,
		},
	});
	return withCookies(response, cookies);
}

const failure = (status: number, error: TheAuthError, cookies: string[] = [], retry?: number) =>
	reply(status, { error }, cookies, retry ? { "Retry-After": String(retry) } : {});

/** Own budget: every open tab may refresh when a session ends. */
function refreshLimiter(web: PersistWeb, store: SecondaryStorage | undefined) {
	const max = web.ctx.config.refreshPerMinute;
	const local = createRateLimiter({ max, window: 60 });
	return async (request: Request): Promise<boolean> => {
		const token = rememberTokenOf(web, request);
		const key = `refresh:${clientDetails(web, request).ip || parseToken(token ?? "")?.familyId || "unknown"}`;
		if (!store) return local.check(key).allowed;
		try {
			return (await store.incr(key, 60)).count <= max;
		} catch {
			return true;
		}
	};
}

function refreshEndpoint(web: PersistWeb, store: SecondaryStorage | undefined): PluginEndpoint {
	const allow = refreshLimiter(web, store);
	return {
		method: "POST",
		path: "/auth/session/refresh",
		metadata: { description: "Trade the remember cookie for a new session" },
		async handler(request, context) {
			if (!strictOriginAllowed(web, request, context.trustedOrigins)) {
				return failure(403, {
					code: "csrf_origin_rejected",
					message: "Request origin is not trusted",
				});
			}
			if (insecureTransport(web, request)) {
				return failure(403, { code: "insecure_transport", message: "Refresh requires https" });
			}
			if (!(await allow(request))) {
				return failure(429, { code: "rate_limited", message: "Too many requests" }, [], 60);
			}
			const { result, setCookies } = await refreshFromCookies(web, request);
			if (!result.success) {
				const code = result.error.code as RefreshErrorCode;
				const retry = code === "refresh_unavailable" ? 1 : undefined;
				return failure(REFRESH_STATUS[code], result.error, setCookies, retry);
			}
			const { rotated, session, rememberExpiresAt } = result.data;
			return reply(
				200,
				{ ok: true, rotated, sessionExpiresAt: session.expiresAt, rememberExpiresAt },
				setCookies,
			);
		},
	};
}

type DeviceHandler = (request: Request, session: Session) => Promise<Response>;

function signedIn(web: PersistWeb, run: DeviceHandler) {
	return async (request: Request, _context: EndpointContext): Promise<Response> => {
		const token = extractToken(request, web.sessionCookieName);
		const session = token ? await web.ctx.sessions().validate(token) : null;
		if (session) return run(request, session);
		const code = rememberTokenOf(web, request) ? "session_expired" : "unauthorized";
		return failure(401, { code, message: "Not authenticated" });
	};
}

const familyId = (request: Request): string =>
	new URL(request.url).searchParams.get("_param_id") ?? "";

/** Maps a device operation to 204 (clearing the caller's own cookies) or its error. */
function done(
	result: Result<{ sessionId?: string }>,
	session: Session,
	own: () => string[],
): Response {
	if (!result.success) {
		return failure(result.error.code === "not_found" ? 404 : 400, result.error);
	}
	return reply(204, null, result.data.sessionId === session.id ? own() : []);
}

function deviceEndpoints(web: PersistWeb): PluginEndpoint[] {
	const { ctx } = web;
	const base = "/auth/session-families";
	return [
		{
			method: "GET",
			path: base,
			metadata: { description: "List remembered devices" },
			handler: signedIn(web, async (_request, session) =>
				reply(200, { devices: await listFamilies(ctx, session.userId, session.id) }),
			),
		},
		{
			method: "PATCH",
			path: `${base}/:id`,
			metadata: { description: "Rename a device" },
			handler: signedIn(web, async (request, session) => {
				const body: unknown = await request.json().catch(() => null);
				const label = (body as { label?: unknown } | null)?.label;
				if (typeof label !== "string") {
					return failure(400, { code: "invalid_body", message: "Missing required field: label" });
				}
				const result = await renameFamily(ctx, session.userId, familyId(request), label);
				return done(result.success ? { success: true, data: {} } : result, session, () => []);
			}),
		},
		{
			method: "DELETE",
			path: `${base}/:id`,
			metadata: { description: "End a device and its session" },
			handler: signedIn(web, async (request, session) =>
				done(await revokeOwned(ctx, session.userId, familyId(request)), session, () => [
					clearSessionCookie(web, request),
					clearRememberCookie(web, request),
				]),
			),
		},
		{
			method: "POST",
			path: `${base}/:id/forget`,
			metadata: { description: "Turn remember off for a device" },
			handler: signedIn(web, async (request, session) =>
				done(await forgetOwned(ctx, session.userId, familyId(request)), session, () => [
					clearRememberCookie(web, request),
				]),
			),
		},
	];
}

export function persistentEndpoints(
	web: PersistWeb,
	rateLimitStore: SecondaryStorage | undefined,
): PluginEndpoint[] {
	return [refreshEndpoint(web, rateLimitStore), ...deviceEndpoints(web)];
}
