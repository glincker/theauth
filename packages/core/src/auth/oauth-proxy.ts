/** OAuth proxy for mobile apps, which cannot safely hold OAuth client secrets. */

import { generateId, randomBytesHex } from "../crypto/web-crypto.js";
import type { TrustedProxyConfig } from "./client-ip.js";
import { rateLimitIpKey, resolveClientIp } from "./client-ip.js";
import { deriveCodeChallenge, generateCodeVerifier } from "./oauth/pkce.js";
import type { OAuthProvider } from "./oauth/types.js";
import type { RateLimiter } from "./rate-limiter.js";
import { createRateLimiter } from "./rate-limiter.js";

export interface OAuthProxyConfig {
	/** Allowed redirect URIs for mobile apps (e.g. `myapp://callback`). Exact matches or scheme-only entries. */
	allowedRedirectUris: string[];
	/** Rate limit per IP. Defaults to 20 requests per 60 seconds. */
	rateLimit?: { max: number; windowSeconds: number };
	/** How long a proxy state entry lives, in seconds. Default: 600. */
	stateTtlSeconds?: number;
	/** Trusted proxy setup for client IP resolution. Forwarded headers are ignored by default. */
	trustedProxy?: TrustedProxyConfig;
	/**
	 * How tokens reach the app. `"code"` (default) requires an S256 `code_challenge` at start and
	 * redirects with a one-time `code`, which the app trades for tokens with its `code_verifier`.
	 * `"redirect"` is for installed apps that cannot be updated yet: tokens go in the redirect URL and
	 * a warning is logged. An updated app can still ask for code delivery with `response_mode=code`.
	 */
	tokenDelivery?: "code" | "redirect";
}

export interface ProxyTokens {
	accessToken: string;
	refreshToken?: string;
	idToken?: string;
	expiresIn?: number;
}

export interface OAuthProxyModule {
	/** Starts the proxy flow: validates `redirectUri` against the allowlist and generates PKCE. */
	startFlow(
		provider: string,
		redirectUri: string,
		state?: string,
		codeChallenge?: string,
		/** Use code delivery for this flow even when `tokenDelivery` is `"redirect"`. */
		requestCode?: boolean,
	): Promise<{ authUrl: string; proxyState: string }>;

	/** Handles the provider callback: looks up the stored state and exchanges the code. */
	handleCallback(
		code: string,
		proxyState: string,
	): Promise<{ redirectUrl: string; tokens: ProxyTokens }>;

	/** Trades the one-time code from the redirect for the tokens (`tokenDelivery: "code"`). */
	exchangeCode(code: string, codeVerifier: string): Promise<ProxyTokens>;

	/** Route HTTP requests to the proxy endpoints. Returns null if no match. */
	handleRequest(request: Request): Promise<Response | null>;
}

interface ProxyStateEntry {
	provider: string;
	redirectUri: string;
	/** Caller's own state value (forwarded to the mobile app on completion). */
	callerState: string | undefined;
	serverCodeVerifier: string;
	serverRedirectUri: string;
	codeChallenge: string | undefined;
	expiresAt: number;
}

const DEFAULT_STATE_TTL_SECONDS = 600;
const DEFAULT_RATE_LIMIT = { max: 20, windowSeconds: 60 };
const GRANT_TTL_MS = 60_000;
const S256_CHALLENGE = /^[A-Za-z0-9_-]{43}$/;

/** Returns true when `uri` is in the allowlist. */
function isAllowedRedirectUri(uri: string, allowedRedirectUris: string[]): boolean {
	for (const allowed of allowedRedirectUris) {
		if (uri === allowed) return true;
		// Scheme-only entry (e.g. `myapp://`) allows any URI under that scheme.
		if (allowed.endsWith("://") && uri.startsWith(allowed)) return true;
	}
	return false;
}

function jsonError(message: string, status: number): Response {
	return new Response(JSON.stringify({ error: message }), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

export function createOAuthProxyModule(
	config: OAuthProxyConfig,
	providers: Record<string, OAuthProvider>,
	/** Base URL of the TheAuth server, e.g. "https://auth.example.com". */
	baseUrl: string,
): OAuthProxyModule {
	const ttlMs = (config.stateTtlSeconds ?? DEFAULT_STATE_TTL_SECONDS) * 1000;
	const rl = config.rateLimit ?? DEFAULT_RATE_LIMIT;
	const rateLimiter: RateLimiter = createRateLimiter({ max: rl.max, window: rl.windowSeconds });

	const tokenLimiter: RateLimiter = createRateLimiter({ max: rl.max, window: rl.windowSeconds });

	const stateStore = new Map<string, ProxyStateEntry>();

	const codeDelivery = (config.tokenDelivery ?? "code") === "code";
	if (!codeDelivery) {
		// biome-ignore lint/suspicious/noConsole: deliberate startup warning for a weaker opt-out
		console.warn(
			'[theauth] oauthProxy: tokenDelivery "redirect" puts provider tokens in the redirect URL. Move apps to code delivery, then remove the option.',
		);
	}
	const grants = new Map<string, { tokens: ProxyTokens; challenge: string; expiresAt: number }>();

	const serverCallbackUri = `${baseUrl.replace(/\/$/, "")}/auth/oauth-proxy/callback`;

	function pruneExpired(): void {
		const now = Date.now();
		for (const [key, entry] of stateStore) {
			if (entry.expiresAt <= now) {
				stateStore.delete(key);
			}
		}
		for (const [key, grant] of grants) {
			if (grant.expiresAt <= now) grants.delete(key);
		}
	}

	async function startFlow(
		providerId: string,
		redirectUri: string,
		callerState?: string,
		codeChallenge?: string,
		requestCode?: boolean,
	): Promise<{ authUrl: string; proxyState: string }> {
		const useCode = codeDelivery || requestCode === true;
		if (!isAllowedRedirectUri(redirectUri, config.allowedRedirectUris)) {
			throw new OAuthProxyError(
				"redirect_uri_not_allowed",
				`Redirect URI is not in the allowlist: ${redirectUri}`,
			);
		}

		const provider = providers[providerId];
		if (!provider) {
			throw new OAuthProxyError("unknown_provider", `Unknown OAuth provider: ${providerId}`);
		}

		if (useCode && !(codeChallenge && S256_CHALLENGE.test(codeChallenge))) {
			throw new OAuthProxyError(
				"pkce_required",
				"A code_challenge (S256, base64url) is required to start the flow.",
			);
		}

		pruneExpired();

		const proxyState = generateId();
		const serverCodeVerifier = generateCodeVerifier();
		const expiresAt = Date.now() + ttlMs;

		stateStore.set(proxyState, {
			provider: providerId,
			redirectUri,
			callerState,
			serverCodeVerifier,
			serverRedirectUri: serverCallbackUri,
			// Set only for code delivery: the callback reads it to choose how tokens are returned.
			codeChallenge: useCode ? codeChallenge : undefined,
			expiresAt,
		});

		// The state we pass to the provider encodes our proxyState so the callback
		// can look it up. We keep it as-is; the provider will round-trip it.
		const authUrl = await provider.getAuthorizationUrl(
			proxyState,
			serverCodeVerifier,
			serverCallbackUri,
		);

		return { authUrl, proxyState };
	}

	async function handleCallback(
		code: string,
		proxyState: string,
	): Promise<{ redirectUrl: string; tokens: ProxyTokens }> {
		const entry = stateStore.get(proxyState);

		if (!entry) {
			throw new OAuthProxyError("invalid_state", "Unknown or already-used proxy state.");
		}

		if (entry.expiresAt <= Date.now()) {
			stateStore.delete(proxyState);
			throw new OAuthProxyError("state_expired", "Proxy state has expired. Start the flow again.");
		}

		// Consume, delete before the network call to prevent replay.
		stateStore.delete(proxyState);

		const provider = providers[entry.provider];
		if (!provider) {
			throw new OAuthProxyError(
				"unknown_provider",
				`Provider "${entry.provider}" is no longer configured.`,
			);
		}

		const providerTokens = await provider.exchangeCode(
			code,
			entry.serverCodeVerifier,
			entry.serverRedirectUri,
		);

		const rawIdToken = providerTokens.raw.id_token;
		const tokens: ProxyTokens = {
			accessToken: providerTokens.accessToken,
			refreshToken: providerTokens.refreshToken,
			idToken: typeof rawIdToken === "string" ? rawIdToken : undefined,
			expiresIn: providerTokens.expiresIn,
		};

		const params = new URLSearchParams();
		if (entry.codeChallenge) {
			const grant = randomBytesHex(32);
			grants.set(grant, {
				tokens,
				challenge: entry.codeChallenge,
				expiresAt: Date.now() + GRANT_TTL_MS,
			});
			params.set("code", grant);
		} else {
			// Tokens as query params so custom-scheme handlers can read them on all platforms.
			params.set("access_token", tokens.accessToken);
			if (tokens.refreshToken) params.set("refresh_token", tokens.refreshToken);
			if (tokens.expiresIn !== undefined) params.set("expires_in", String(tokens.expiresIn));
			if (tokens.idToken) params.set("id_token", tokens.idToken);
		}
		if (entry.callerState) {
			params.set("state", entry.callerState);
		}

		const separator = entry.redirectUri.includes("?") ? "&" : "?";
		const redirectUrl = `${entry.redirectUri}${separator}${params.toString()}`;

		return { redirectUrl, tokens };
	}

	async function exchangeCode(code: string, codeVerifier: string): Promise<ProxyTokens> {
		const grant = grants.get(code);
		// One attempt per code, right or wrong.
		grants.delete(code);
		if (
			!grant ||
			grant.expiresAt <= Date.now() ||
			(await deriveCodeChallenge(codeVerifier)) !== grant.challenge
		) {
			throw new OAuthProxyError("invalid_grant", "Invalid or expired code.");
		}
		return grant.tokens;
	}

	async function handleRequest(request: Request): Promise<Response | null> {
		const url = new URL(request.url);
		const pathname = url.pathname.replace(/\/$/, "");

		if (request.method === "GET" && pathname.endsWith("/auth/oauth-proxy/start")) {
			const ip = rateLimitIpKey(
				resolveClientIp(request, config.trustedProxy) ?? "unknown",
				config.trustedProxy?.ipv6Subnet,
			);
			const rlResult = rateLimiter.check(ip);
			if (!rlResult.allowed) {
				return jsonError("Too many requests", 429);
			}

			const provider = url.searchParams.get("provider");
			const redirectUri = url.searchParams.get("redirect_uri");
			const callerState = url.searchParams.get("state") ?? undefined;
			const codeChallenge = url.searchParams.get("code_challenge") ?? undefined;

			if (!provider) {
				return jsonError("Missing required query parameter: provider", 400);
			}
			if (!redirectUri) {
				return jsonError("Missing required query parameter: redirect_uri", 400);
			}

			try {
				const result = await startFlow(
					provider,
					redirectUri,
					callerState,
					codeChallenge,
					url.searchParams.get("response_mode") === "code",
				);
				return new Response(JSON.stringify(result), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			} catch (err) {
				if (err instanceof OAuthProxyError) {
					return jsonError(err.message, 400);
				}
				return jsonError("Failed to start OAuth proxy flow", 500);
			}
		}

		if (request.method === "GET" && pathname.endsWith("/auth/oauth-proxy/callback")) {
			const code = url.searchParams.get("code");
			const proxyState = url.searchParams.get("state");
			const errorParam = url.searchParams.get("error");

			if (errorParam) {
				// Provider returned an error, we need to redirect the mobile app to
				// an error state. Try to look up the state to find the redirect_uri.
				const entry = proxyState ? stateStore.get(proxyState) : undefined;
				if (entry) {
					stateStore.delete(proxyState as string);
					const params = new URLSearchParams({ error: errorParam });
					if (entry.callerState) params.set("state", entry.callerState);
					const sep = entry.redirectUri.includes("?") ? "&" : "?";
					return Response.redirect(`${entry.redirectUri}${sep}${params.toString()}`, 302);
				}
				return jsonError(`Provider returned error: ${errorParam}`, 400);
			}

			if (!code) {
				return jsonError("Missing required query parameter: code", 400);
			}
			if (!proxyState) {
				return jsonError("Missing required query parameter: state", 400);
			}

			try {
				const { redirectUrl } = await handleCallback(code, proxyState);
				return Response.redirect(redirectUrl, 302);
			} catch (err) {
				if (err instanceof OAuthProxyError) {
					return jsonError(err.message, 400);
				}
				return jsonError("OAuth callback failed", 500);
			}
		}

		if (request.method === "POST" && pathname.endsWith("/auth/oauth-proxy/token")) {
			const ip = rateLimitIpKey(
				resolveClientIp(request, config.trustedProxy) ?? "unknown",
				config.trustedProxy?.ipv6Subnet,
			);
			if (!tokenLimiter.check(ip).allowed) return jsonError("Too many requests", 429);
			let body: Record<string, unknown>;
			try {
				body = (await request.json()) as Record<string, unknown>;
			} catch {
				return jsonError("Invalid JSON body", 400);
			}
			const code = body?.code;
			const verifier = body?.code_verifier;
			if (typeof code !== "string" || typeof verifier !== "string") {
				return jsonError("Missing required fields: code, code_verifier", 400);
			}
			try {
				const tokens = await exchangeCode(code, verifier);
				return new Response(JSON.stringify(tokens), {
					status: 200,
					headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
				});
			} catch (err) {
				if (err instanceof OAuthProxyError) return jsonError(err.message, 400);
				return jsonError("OAuth token exchange failed", 500);
			}
		}

		return null;
	}

	return { startFlow, handleCallback, exchangeCode, handleRequest };
}

export class OAuthProxyError extends Error {
	readonly code: string;

	constructor(code: string, message: string) {
		super(message);
		this.name = "OAuthProxyError";
		this.code = code;
	}
}
