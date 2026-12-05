/** HTTP route dispatchers for the SSO endpoints. */

import type { TheAuthLogger } from "../observability/types.js";
import type { SessionManager } from "../session/session.js";
import type { RequestUserResolver } from "./request-user.js";
import { authenticationRequired, isImpersonationRequest, requestUserId } from "./request-user.js";
import type { SsoConfig, SsoModule } from "./sso-types.js";
import { SSO_ERROR, SsoError } from "./sso-types.js";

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

	return async function refusal(request: Request): Promise<Response | null> {
		if (!authorize) return globalAdminOnly(request);
		try {
			// Cloned so an authorizer that reads the body leaves it readable for the route.
			if ((await authorize(request.clone())) === true) return null;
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
	options: SsoRouteOptions = {},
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
			const denied = await refusal(request);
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
			const denied = await refusal(request);
			if (denied) return denied;
			const orgId = decodeURIComponent(listMatch[1] ?? "");
			const conns = await listConnections(orgId);
			return json(conns);
		}

		const deleteMatch = /^\/auth\/sso\/connections\/([^/]+)$/.exec(pathname);
		if (method === "DELETE" && deleteMatch) {
			const denied = await refusal(request);
			if (denied) return denied;
			const connId = decodeURIComponent(deleteMatch[1] ?? "");
			await removeConnection(connId);
			return json({ success: true });
		}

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
			try {
				const authUrl = await getSamlAuthUrl(connId, relayState);
				return new Response(null, { status: 302, headers: { Location: authUrl } });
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
			try {
				// RelayState resolves the stored AuthnRequest id, so InResponseTo is enforced.
				const result = await handleSamlResponse(connId, samlResponse, { relayState });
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
			const state = url.searchParams.get("state") ?? undefined;
			const nonce = url.searchParams.get("nonce") ?? undefined;
			try {
				const authUrl = await getOidcAuthUrl(connId, state, nonce);
				return new Response(null, { status: 302, headers: { Location: authUrl } });
			} catch (err) {
				return json({ error: err instanceof Error ? err.message : "Unknown error" }, 400);
			}
		}

		const oidcCbMatch = /^\/auth\/sso\/oidc\/([^/]+)\/callback$/.exec(pathname);
		if (method === "GET" && oidcCbMatch) {
			const connId = decodeURIComponent(oidcCbMatch[1] ?? "");
			const code = url.searchParams.get("code");
			if (!code) return json({ error: "Missing code parameter" }, 400);
			try {
				const result = await handleOidcCallback(connId, code);
				return json(result);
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
