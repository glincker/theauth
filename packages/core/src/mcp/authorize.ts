import { resolveAuthEvidence } from "./authorize-step-up.js";
import { looksLikeCimdClientId } from "./cimd-url.js";
import { checkClientAgentOwner } from "./client-agent-owner.js";
import { resolveClient } from "./client-metadata.js";
import { filterRequestedScopes, redirectUriAllowed, resolveResource } from "./lenient.js";
import type {
	McpAuthContext,
	McpAuthorizationCode,
	McpAuthorizeResult,
	McpClient,
	Result,
} from "./types.js";
import { McpAuthorizeRequestSchema } from "./types.js";
import { generateAuthorizationCode } from "./utils.js";

/** Whether the operator vouched for this client, so a code may be issued with no consent screen. */
async function maySkipConsent(ctx: McpAuthContext, client: McpClient): Promise<boolean> {
	// A metadata document is self-asserted by whoever controls its URL, whatever the config says.
	if (client.source === "cimd") return false;
	if (ctx.config.preRegisteredClients?.some((c) => c.clientId === client.clientId)) return true;
	const rule = ctx.config.skipConsent;
	return (typeof rule === "function" ? await rule(client) : rule) === true;
}

function loginRequired(ctx: McpAuthContext, request: Request): Result<McpAuthorizeResult> {
	return {
		success: false,
		error: {
			code: "LOGIN_REQUIRED",
			message: "User must be authenticated before authorization",
			details: {
				loginPage: ctx.config.loginPage,
				// Pass all original query params so the login page can redirect back
				returnTo: request.url,
			},
		},
	};
}

/**
 * Handle the OAuth 2.1 authorization endpoint.
 * Validates the request parameters, checks the client, enforces PKCE S256, validates Resource Indicators (RFC 8707), and issues an authorization code. The `ctx.resolveUserId(request)` hook must return a non-null user ID for the currently authenticated user.
 */
export async function handleAuthorize(
	ctx: McpAuthContext,
	request: Request,
): Promise<Result<McpAuthorizeResult>> {
	const url = new URL(request.url);
	const params: Record<string, string> = {};
	for (const [key, value] of url.searchParams.entries()) {
		params[key] = value;
	}

	// Lenient clients may omit `resource`; default it before schema validation.
	if (params.resource === undefined && ctx.config.lenientClients?.optionalResource === true) {
		const defaulted = resolveResource(ctx, undefined);
		if (!defaulted.success) return defaulted;
		params.resource = defaulted.data;
	}

	const parsed = McpAuthorizeRequestSchema.safeParse(params);
	if (!parsed.success) {
		return {
			success: false,
			error: {
				code: "INVALID_REQUEST",
				message: "Invalid authorization request parameters",
				details: { issues: parsed.error.flatten().fieldErrors },
			},
		};
	}

	const {
		client_id: clientId,
		redirect_uri: redirectUri,
		scope: scopeParam,
		state,
		code_challenge: codeChallenge,
		code_challenge_method: codeChallengeMethod,
		resource: requestedResource,
		acr_values: acrValues,
		max_age: maxAge,
	} = parsed.data;

	// An anonymous request never makes the server fetch or store a client document: that would
	// let anyone drive outbound requests and storage growth. A CIMD client is resolved only
	// once the user is logged in (the login page sends them back here).
	let userId: string | null | undefined;
	if (ctx.config.clientIdMetadataDocuments?.enabled === true && looksLikeCimdClientId(clientId)) {
		userId = await ctx.resolveUserId(request);
		if (!userId) return loginRequired(ctx, request);
	}

	const client = await resolveClient(ctx, clientId);
	if (!client) {
		return {
			success: false,
			error: {
				code: "INVALID_CLIENT",
				message: `Unknown client_id: ${clientId}`,
			},
		};
	}

	if (client.disabled) {
		return {
			success: false,
			error: {
				code: "INVALID_CLIENT",
				message: "Client is disabled",
			},
		};
	}

	// Anyone can register a client, so signing in is not approval: the user has to see a consent page.
	if (!ctx.config.consentPage && !(await maySkipConsent(ctx, client))) {
		return {
			success: false,
			error: {
				code: "CONSENT_REQUIRED",
				message:
					"This client needs user consent, but no consentPage is configured. Set consentPage, list the client in preRegisteredClients, or allow it with skipConsent",
			},
		};
	}

	if (!redirectUriAllowed(ctx, client, redirectUri)) {
		return {
			success: false,
			error: {
				code: "INVALID_REDIRECT_URI",
				message: "redirect_uri does not match any registered redirect URI",
			},
		};
	}

	// PKCE validation: S256 only
	if (codeChallengeMethod !== "S256") {
		return {
			success: false,
			error: {
				code: "INVALID_REQUEST",
				message: "Only S256 code_challenge_method is supported",
			},
		};
	}

	// Validate resource parameter (RFC 8707)
	// `resource` is the canonical configured resource the token binds to.
	const resolvedResource = resolveResource(ctx, requestedResource);
	if (!resolvedResource.success) return resolvedResource;
	const resource = resolvedResource.data;

	const requestedScopes = scopeParam ? scopeParam.split(" ").filter(Boolean) : [];
	const filtered = filterRequestedScopes(ctx, requestedScopes);
	if (!filtered.success) return filtered;
	const effectiveScopes = filtered.data.length > 0 ? filtered.data : ["openid"];

	userId ??= await ctx.resolveUserId(request);
	if (!userId) return loginRequired(ctx, request);

	// A client an admin bound to someone else's agent never gets a code for this user.
	const owner = await checkClientAgentOwner(
		ctx,
		{ clientId, agentId: client.agentId, userId },
		"ACCESS_DENIED",
	);
	if (!owner.success) return owner;

	// Step-up (RFC 9470): acr_values and max_age are checked against how the user signed in.
	const evidence = await resolveAuthEvidence(
		ctx,
		request,
		{ acr_values: acrValues, max_age: maxAge },
		request.url,
	);
	if (!evidence.success) return evidence;

	// Consent page redirect
	// When a consent page is configured, redirect the user to it instead
	// of issuing an authorization code immediately.  The consent page
	// collects explicit user approval and then calls approveConsent().
	if (ctx.config.consentPage) {
		const consentUrl = new URL(ctx.config.consentPage);
		consentUrl.searchParams.set("client_id", clientId);
		consentUrl.searchParams.set("redirect_uri", redirectUri);
		consentUrl.searchParams.set("scope", effectiveScopes.join(" "));
		if (state) {
			consentUrl.searchParams.set("state", state);
		}
		consentUrl.searchParams.set("code_challenge", codeChallenge);
		consentUrl.searchParams.set("code_challenge_method", codeChallengeMethod);
		consentUrl.searchParams.set("resource", resource);
		return {
			success: true,
			data: {
				redirectUri: consentUrl.toString(),
				code: "",
				state: state ?? null,
			},
		};
	}

	const code = generateAuthorizationCode();
	const now = new Date();
	const expiresAt = new Date(now.getTime() + ctx.config.codeTtl * 1000);

	const authCode: McpAuthorizationCode = {
		code,
		clientId,
		userId,
		redirectUri,
		scope: effectiveScopes,
		codeChallenge,
		codeChallengeMethod: "S256",
		resource,
		...(evidence.data ? { auth: evidence.data } : {}),
		expiresAt,
		createdAt: now,
	};

	await ctx.storeAuthorizationCode(authCode);

	const redirectUrl = new URL(redirectUri);
	redirectUrl.searchParams.set("code", code);
	if (state) {
		redirectUrl.searchParams.set("state", state);
	}
	// RFC 9207: tell the client which authorization server answered.
	redirectUrl.searchParams.set("iss", ctx.config.issuer);

	return {
		success: true,
		data: {
			redirectUri: redirectUrl.toString(),
			code,
			state: state ?? null,
		},
	};
}
