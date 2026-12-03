/** Changes to existing endpoints while persistent sessions are on. */

import type { PluginEndpoint } from "../../plugin/types.js";
import { revokeFamily } from "./context.js";
import { revokeUserFamilies, verifyToken } from "./manage.js";
import type { PersistWeb } from "./web.js";
import {
	clearIntentCookie,
	clearRememberCookie,
	clearSessionCookie,
	rememberTokenOf,
	withCookies,
} from "./web.js";

const json = (status: number, body: unknown): Response =>
	new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** Logout also ends the device named by the remember cookie, so it works after the session died. */
function signOut(web: PersistWeb, endpoint: PluginEndpoint): PluginEndpoint {
	return {
		...endpoint,
		async handler(request, context) {
			const token = rememberTokenOf(web, request);
			if (!token) return endpoint.handler(request, context);
			try {
				const family = await verifyToken(web.ctx, token);
				if (family) await revokeFamily(web.ctx, family.id, "logout");
			} catch {
				return json(500, { error: { code: "internal", message: "Sign out failed, try again" } });
			}
			const basePath = new URL(request.url).pathname.replace(/\/auth\/sign-out\/?$/, "");
			const cookies = [
				clearRememberCookie(web, request),
				clearIntentCookie(web, request, basePath),
			];
			const response = await endpoint.handler(request, context);
			if (response.status !== 401) return withCookies(response, cookies);
			return withCookies(json(200, { success: true }), [
				...cookies,
				clearSessionCookie(web, request),
			]);
		},
	};
}

/** Tells a client that a refresh may help. */
function sessionRead(web: PersistWeb, endpoint: PluginEndpoint): PluginEndpoint {
	return {
		...endpoint,
		async handler(request, context) {
			const response = await endpoint.handler(request, context);
			if (response.status !== 401 || !rememberTokenOf(web, request)) return response;
			return json(401, { error: "Not authenticated", code: "session_expired" });
		},
	};
}

/** Removing the second factor ends every remembered device of the user. */
function secondFactorRemoval(web: PersistWeb, endpoint: PluginEndpoint): PluginEndpoint {
	return {
		...endpoint,
		async handler(request, context) {
			const user = await context.getUser(request);
			const response = await endpoint.handler(request, context);
			if (user && response.ok) {
				await revokeUserFamilies(web.ctx, user.id, "mfa_reset", { keepSessions: true });
			}
			return response;
		},
	};
}

export function wrapExisting(web: PersistWeb, endpoint: PluginEndpoint): PluginEndpoint | null {
	if (endpoint.path === "/auth/sign-out") return signOut(web, endpoint);
	if (endpoint.path === "/auth/session") return sessionRead(web, endpoint);
	if (endpoint.path === "/auth/2fa/disable") return secondFactorRemoval(web, endpoint);
	return null;
}
