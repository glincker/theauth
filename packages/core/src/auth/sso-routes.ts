import type { TrustedProxyConfig } from "./client-ip.js";
import { rateLimitIpKey, resolveClientIp } from "./client-ip.js";
import type { OidcStateFlow } from "./sso-oidc-state.js";
/** HTTP route dispatchers for the SSO endpoints. */

import type { TheAuthLogger } from "../observability/types.js";
import { getCookie } from "../plugin/helpers.js";
import { secureCookieFor, serializeCookie } from "../session/cookie.js";
import type { SessionManager } from "../session/session.js";
import type { RequestUserResolver } from "./request-user.js";
import { authenticationRequired, isImpersonationRequest, requestUserId } from "./request-user.js";
import type { RateLimiter } from "./sso-rate-limit.js";
import type { SsoConfig, SsoModule } from "./sso-types.js";
import { SSO_ERROR, SsoError } from "./sso-types.js";
import { SAML_COOKIE_PREFIX, stateCookieName } from "./state-cookie.js";

/** Longest app `state` kept with a pending sign-in. */
const MAX_APP_STATE = 1024;

function json(data: unknown, status = 200): Response {
	return new Response(JSON.stringify(data), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

/** Who may manage connections when `authorizeConnectionRoutes` is unset. */
export interface SsoManagementAccess {
	sessionManager?: SessionManager | null;
	resolveUser?: RequestUserResolver;
	/** Global admins. */
	isAdmin?: (userId: string) => Promise<boolean>;
}

export interface SsoRouteOptions {
	access?: SsoManagementAccess;
	authorizeConnectionRoutes?: SsoConfig["authorizeConnectionRoutes"];
	logger?: Pick<TheAuthLogger, "warn">;
	connectionOrgId?: (connectionId: string) => Promise<string | undefined>;
	trustedProxy?: TrustedProxyConfig;
	baseUrl?: string;
	/** Present when the ACS route must see the cookie of the browser that started the sign-in. */
	samlBinding?: { ttlSeconds: number };
	startLimiter: RateLimiter;
	requireOidcProvider: (connectionId: string) => Promise<unknown>;
	/** Binds OIDC state and nonce to the browser that started the sign-in. */
	oidcState: OidcStateFlow;
}

/** Returns a check that resolves to a refusal when the caller may not manage connections. */
function createConnectionGuard(options: SsoRouteOptions) {
	const { authorizeConnectionRoutes: authorize, logger, access = {} } = options;
	const forbidden = () =>
		json({ error: "Forbidden", code: SSO_ERROR.CONNECTION_ROUTE_FORBIDDEN }, 403);

	async function globalAdminOnly(request: Request): Promise<Response | null> {
		if (await isImpersonationRequest(request, access.sessionManager)) return forbidden();
		const userId = await requestUserId(request, access.resolveUser);
		if (!userId) return authenticationRequired();
		return (await access.isAdmin?.(userId)) === true ? null : forbidden();
	}

	return async function refusal(request: Request, orgId?: string): Promise<Response | null> {
		if (!authorize) return globalAdminOnly(request);
		if (await isImpersonationRequest(request, access.sessionManager)) return forbidden();
		try {
			// Cloned so an authorizer that reads the body leaves it readable for the route.
			if ((await authorize(request.clone(), { orgId })) === true) return null;
		} catch (err) {
			logger?.warn("sso.authorizeConnectionRoutes threw, refusing the request", {
				error: err instanceof Error ? err.message : String(err),
			});
		}
		return forbidden();
	};
}

export function createSsoRouteHandlers(
	ctx: Pick<
		SsoModule,
		| "createConnection"
		| "listConnections"
		| "removeConnection"
		| "getSamlAuthUrl"
		| "handleSamlResponse"
		| "getOidcAuthUrl"
		| "handleOidcCallback"
	>,
	options: SsoRouteOptions,
): Pick<SsoModule, "handleRequest" | "handleLoginRequest"> {
	const {
		createConnection,
		listConnections,
		removeConnection,
		getSamlAuthUrl,
		handleSamlResponse,
		getOidcAuthUrl,
		handleOidcCallback,
	} = ctx;

	const refusal = createConnectionGuard(options);

	async function handleConnectionRequest(request: Request): Promise<Response | null> {
		const { pathname } = new URL(request.url);
		const { method } = request;

		if (method === "POST" && pathname === "/auth/sso/connections") {
			const peeked = (await request
				.clone()
				.json()
				.catch(() => null)) as { orgId?: unknown } | null;
			const denied = await refusal(
				request,
				typeof peeked?.orgId === "string" ? peeked.orgId : undefined,
			);
			if (denied) return denied;
			let body: unknown;
			try {
				body = await request.json();
			} catch {
				return json({ error: "Invalid JSON body" }, 400);
			}
			const b = body as Record<string, unknown>;
			if (
				typeof b.orgId !== "string" ||
				typeof b.providerId !== "string" ||
				typeof b.type !== "string" ||
				typeof b.domain !== "string"
			) {
				return json({ error: "Missing required fields: orgId, providerId, type, domain" }, 400);
			}
			if (b.type !== "saml" && b.type !== "oidc") {
				return json({ error: "type must be 'saml' or 'oidc'" }, 400);
			}
			const conn = await createConnection({
				orgId: b.orgId,
				providerId: b.providerId,
				type: b.type,
				domain: b.domain,
			});
			return json(conn, 201);
		}

		const listMatch = /^\/auth\/sso\/connections\/([^/]+)$/.exec(pathname);
		if (method === "GET" && listMatch) {
			const orgId = decodeURIComponent(listMatch[1] ?? "");
			const denied = await refusal(request, orgId);
			if (denied) return denied;
			const conns = await listConnections(orgId);
			return json(conns);
		}

		const deleteMatch = /^\/auth\/sso\/connections\/([^/]+)$/.exec(pathname);
		if (method === "DELETE" && deleteMatch) {
			const connId = decodeURIComponent(deleteMatch[1] ?? "");
			const denied = await refusal(request, await options.connectionOrgId?.(connId));
			if (denied) return denied;
			await removeConnection(connId);
			return json({ success: true });
		}

		return null;
	}

	/** The failed-login budget of one client. */
	function clientKeyOf(request: Request): string | undefined {
		const ip = resolveClientIp(request, options.trustedProxy);
		return ip ? rateLimitIpKey(ip, options.trustedProxy?.ipv6Subnet) : undefined;
	}

	/** Null when allowed. Counts every start, because each one stores a pending record. */
	function startLimited(request: Request, connId: string): Response | null {
		const ip = resolveClientIp(request, options.trustedProxy);
		// A shared bucket would let one caller block sign-in for the whole connection.
		if (!ip) return null;
		const key = `${connId}:${rateLimitIpKey(ip, options.trustedProxy?.ipv6Subnet)}`;
		if (options.startLimiter.blocked(key)) {
			return json({ error: "Too many sign-in attempts", code: SSO_ERROR.RATE_LIMITED }, 429);
		}
		options.startLimiter.fail(key);
		return null;
	}

	async function handleLoginRequest(request: Request): Promise<Response | null> {
		const url = new URL(request.url);
		const { pathname } = url;
		const { method } = request;

		const samlInitMatch = /^\/auth\/sso\/saml\/([^/]+)$/.exec(pathname);
		if (method === "GET" && samlInitMatch) {
			const connId = decodeURIComponent(samlInitMatch[1] ?? "");
			const relayState = url.searchParams.get("relayState") ?? undefined;
			const limited = startLimited(request, connId);
			if (limited) return limited;
			try {
				const authUrl = await getSamlAuthUrl(connId, relayState);
				const headers = new Headers({ Location: authUrl });
				const token = new URL(authUrl).searchParams.get("RelayState");
				if (options.samlBinding && token) {
					headers.append(
						"Set-Cookie",
						// The IdP posts back cross-site, so only SameSite=None reaches the ACS route.
						serializeCookie(stateCookieName(SAML_COOKIE_PREFIX, token), "1", {
							maxAge: options.samlBinding.ttlSeconds,
							path: "/",
							secure: true,
							httpOnly: true,
							sameSite: "none",
						}),
					);
				}
				return new Response(null, { status: 302, headers });
			} catch (err) {
				return json({ error: err instanceof Error ? err.message : "Unknown error" }, 400);
			}
		}

		const samlAcsMatch = /^\/auth\/sso\/saml\/([^/]+)\/acs$/.exec(pathname);
		if (method === "POST" && samlAcsMatch) {
			const connId = decodeURIComponent(samlAcsMatch[1] ?? "");
			let samlResponse: string;
			let relayState: string | undefined;
			try {
				const formData = await request.formData();
				const val = formData.get("SAMLResponse");
				if (typeof val !== "string") throw new Error("Missing SAMLResponse");
				samlResponse = val;
				const rs = formData.get("RelayState");
				relayState = typeof rs === "string" && rs.length > 0 ? rs : undefined;
			} catch {
				return json({ error: "Missing or invalid SAMLResponse" }, 400);
			}
			// Checked before the pending request is used up, so a stranger cannot burn it.
			if (
				options.samlBinding &&
				relayState &&
				getCookie(request, stateCookieName(SAML_COOKIE_PREFIX, relayState)) === null
			) {
				return json(
					{
						error: "This sign-in was not started in this browser",
						code: SSO_ERROR.SAML_REQUEST_NOT_FOUND,
					},
					401,
				);
			}
			try {
				// RelayState resolves the stored AuthnRequest id, so InResponseTo is enforced.
				const result = await handleSamlResponse(connId, samlResponse, {
					relayState,
					clientKey: clientKeyOf(request),
				});
				return json(result);
			} catch (err) {
				const status = err instanceof SsoError && err.code === SSO_ERROR.RATE_LIMITED ? 429 : 401;
				return json(
					{
						error: err instanceof Error ? err.message : "SAML error",
						code: err instanceof SsoError ? err.code : "SAML_ERROR",
					},
					status,
				);
			}
		}

		const oidcInitMatch = /^\/auth\/sso\/oidc\/([^/]+)$/.exec(pathname);
		if (method === "GET" && oidcInitMatch) {
			const connId = decodeURIComponent(oidcInitMatch[1] ?? "");
			// The app's own `state` comes back as `relayState`: the provider only sees ours.
			const appState = url.searchParams.get("state") ?? undefined;
			if (appState !== undefined && appState.length > MAX_APP_STATE) {
				return json({ error: "state is too long" }, 400);
			}
			try {
				// Before anything is stored.
				await options.requireOidcProvider(connId);
				const limited = startLimited(request, connId);
				if (limited) return limited;
				const { state, nonce } = await options.oidcState.issue(connId, appState);
				const authUrl = await getOidcAuthUrl(connId, state, nonce);
				const secure = secureCookieFor(options.baseUrl, request, options.trustedProxy);
				return new Response(null, {
					status: 302,
					headers: {
						Location: authUrl,
						"Set-Cookie": options.oidcState.cookie(state, secure),
					},
				});
			} catch (err) {
				return json({ error: err instanceof Error ? err.message : "Unknown error" }, 400);
			}
		}

		const oidcCbMatch = /^\/auth\/sso\/oidc\/([^/]+)\/callback$/.exec(pathname);
		if (method === "GET" && oidcCbMatch) {
			const connId = decodeURIComponent(oidcCbMatch[1] ?? "");
			const code = url.searchParams.get("code");
			if (!code) return json({ error: "Missing code parameter" }, 400);
			const pending = await options.oidcState.consume(
				request,
				connId,
				url.searchParams.get("state"),
			);
			if (!pending) {
				return json(
					{
						error: "Unknown, expired or foreign sign-in state",
						code: SSO_ERROR.OIDC_STATE_INVALID,
					},
					401,
				);
			}
			try {
				const result = await handleOidcCallback(connId, code, pending.nonce, clientKeyOf(request));
				return json({
					...result,
					...(pending.appState !== undefined && { relayState: pending.appState }),
				});
			} catch (err) {
				const status = err instanceof SsoError && err.code === SSO_ERROR.RATE_LIMITED ? 429 : 401;
				return json(
					{
						error: err instanceof Error ? err.message : "OIDC error",
						code: err instanceof SsoError ? err.code : "OIDC_ERROR",
					},
					status,
				);
			}
		}

		return null;
	}

	async function handleRequest(request: Request): Promise<Response | null> {
		return (await handleConnectionRequest(request)) ?? handleLoginRequest(request);
	}

	return { handleRequest, handleLoginRequest };
}
