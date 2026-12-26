/**
 * OAuth Device Authorization Grant (RFC 8628) for CLIs, TVs and other input-constrained devices.
 *
 * @example
 * ```typescript
 * const deviceAuth = createDeviceAuthModule({
 *   verificationUri: 'https://example.com/device',
 *   resolveUser: async (req) => myApp.currentUser(req),
 *   issueToken: async (userId) => ({ accessToken: await mint(userId), expiresIn: 3600 }),
 * });
 * const res = await deviceAuth.handleRequest(request);
 * ```
 */

import { randomBytes, sha256, toHex } from "../crypto/web-crypto.js";
import type { TheAuthPlugin } from "../plugin/types.js";
import { memoryStorage } from "../storage/memory.js";
import type {
	DeviceAuthConfig,
	DeviceAuthEvent,
	DeviceAuthModule,
	DeviceAuthStatus,
	DeviceCodeRequest,
	DeviceCodeResponse,
	DeviceTokenGrant,
} from "./device-auth-types.js";
import { DEVICE_CODE_GRANT_TYPE, DeviceAuthError } from "./device-auth-types.js";
import { isImpersonationRequest } from "./request-user.js";
import { SignInGateError, signInGateResponse } from "./sign-in-gate-http.js";

export * from "./device-auth-types.js";

type GrantState = "pending" | "authorized" | "denied";

interface StoredGrant {
	state: GrantState;
	userCodeHash: string;
	expiresAt: number;
	interval: number;
	userId?: string;
	clientId?: string;
	scope?: string;
}

const DEFAULT_CODE_LENGTH = 4;
const DEFAULT_CODE_EXPIRY_SECONDS = 900;
const DEFAULT_POLL_INTERVAL_SECONDS = 5;
const DEFAULT_ATTEMPT_LIMIT = 5;
const DEFAULT_ATTEMPT_WINDOW_SECONDS = 900;
/** RFC 8628 section 3.5: add 5 seconds to the interval on slow_down. */
const SLOW_DOWN_STEP_SECONDS = 5;
const USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"; // consonants only, avoids ambiguous chars

function json(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			"Content-Type": "application/json",
			"Cache-Control": "no-store",
			Pragma: "no-cache",
		},
	});
}

function oauthError(error: string, description: string, status = 400, extra?: object): Response {
	return json({ error, error_description: description, ...extra }, status);
}

async function parseBody(request: Request): Promise<Record<string, unknown>> {
	try {
		const type = request.headers.get("content-type") ?? "";
		if (type.includes("application/x-www-form-urlencoded")) {
			return Object.fromEntries(new URLSearchParams(await request.text()));
		}
		const parsed: unknown = await request.json();
		return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
	} catch {
		return {};
	}
}

function str(value: unknown, max = 256): string | undefined {
	return typeof value === "string" && value.length > 0 ? value.slice(0, max) : undefined;
}

function generateDeviceCode(): string {
	return toHex(randomBytes(32));
}

/** "XXXX-XXXX" from a consonant-only alphabet (no vowels, no look-alikes). */
function generateUserCode(segmentLength: number): string {
	const total = segmentLength * 2;
	// Rejection sampling: drop bytes in the biased tail so each letter is equally likely.
	const limit = 256 - (256 % USER_CODE_ALPHABET.length);
	const chars: string[] = [];
	while (chars.length < total) {
		for (const byte of randomBytes(total * 2)) {
			if (byte >= limit) continue;
			chars.push(USER_CODE_ALPHABET[byte % USER_CODE_ALPHABET.length] ?? "B");
			if (chars.length === total) break;
		}
	}
	return `${chars.slice(0, segmentLength).join("")}-${chars.slice(segmentLength).join("")}`;
}

function normaliseUserCode(raw: string): string {
	return raw.trim().toUpperCase().replace(/[\s-]/g, "");
}

function buildCompleteUri(base: string, userCode: string): string {
	try {
		const url = new URL(base);
		url.searchParams.set("user_code", userCode);
		return url.toString();
	} catch {
		return `${base}?user_code=${encodeURIComponent(userCode)}`;
	}
}

export function createDeviceAuthModule(config: DeviceAuthConfig): DeviceAuthModule {
	const segmentLength = config.codeLength ?? DEFAULT_CODE_LENGTH;
	const codeExpirySeconds = config.codeExpirySeconds ?? DEFAULT_CODE_EXPIRY_SECONDS;
	const baseInterval = config.pollIntervalSeconds ?? DEFAULT_POLL_INTERVAL_SECONDS;
	const attemptLimit = config.userCodeAttemptLimit ?? DEFAULT_ATTEMPT_LIMIT;
	const attemptWindow = config.userCodeAttemptWindowSeconds ?? DEFAULT_ATTEMPT_WINDOW_SECONDS;
	const storage = config.storage ?? memoryStorage();

	let verificationOrigin: string | null = null;
	try {
		verificationOrigin = new URL(config.verificationUri).origin;
	} catch {
		verificationOrigin = null;
	}
	const allowedOrigins = new Set([
		...(verificationOrigin ? [verificationOrigin] : []),
		...(config.trustedOrigins ?? []),
	]);

	const deviceKey = (hash: string) => `device:${hash}`;
	const userKey = (hash: string) => `user:${hash}`;
	const slowKey = (hash: string) => `slow:${hash}`;

	async function emit(event: DeviceAuthEvent): Promise<void> {
		try {
			await config.onEvent?.(event);
		} catch {
			// Audit sinks must never break the auth flow.
		}
	}

	async function load(deviceHash: string): Promise<StoredGrant | null> {
		const raw = await storage.get(deviceKey(deviceHash));
		if (!raw) return null;
		try {
			const grant = JSON.parse(raw) as StoredGrant;
			return grant.expiresAt > Date.now() ? grant : null;
		} catch {
			return null;
		}
	}

	async function save(deviceHash: string, grant: StoredGrant): Promise<void> {
		const ttl = Math.max(Math.ceil((grant.expiresAt - Date.now()) / 1000), 1);
		await storage.set(deviceKey(deviceHash), JSON.stringify(grant), ttl);
	}

	async function destroy(deviceHash: string, grant: StoredGrant): Promise<void> {
		await storage.delete(deviceKey(deviceHash));
		await storage.delete(userKey(grant.userCodeHash));
		await storage.delete(slowKey(deviceHash));
	}

	/** Find the pending grant for a user code, enforcing the per-user attempt limit. */
	async function lookupByUserCode(
		userCode: string,
		actorId: string,
	): Promise<{ deviceHash: string; grant: StoredGrant }> {
		const attemptsKey = `attempts:${actorId}`;
		const hitsKey = `attempt-hits:${actorId}`;
		// Spent before the lookup, so parallel guesses cannot all see a free budget.
		const spent = await storage.incr(attemptsKey, attemptWindow);
		const hits = Number.parseInt((await storage.get(hitsKey)) ?? "0", 10);
		if (spent.count - hits > attemptLimit) {
			throw new DeviceAuthError("too_many_attempts", "Too many incorrect codes, try again later");
		}

		const userHash = await sha256(normaliseUserCode(userCode));
		const deviceHash = await storage.get(userKey(userHash));
		const grant = deviceHash ? await load(deviceHash) : null;
		if (!deviceHash || !grant) {
			throw new DeviceAuthError("invalid_user_code", "User code not found or expired");
		}
		// A correct code gets its attempt back, for no longer than the window it was spent in.
		const left = Math.floor((spent.expiresAt - Date.now()) / 1000);
		await storage.incr(hitsKey, Math.max(left, 1));
		return { deviceHash, grant };
	}

	async function requestCode(request: DeviceCodeRequest = {}): Promise<DeviceCodeResponse> {
		const { clientId, scope } = request;
		if (config.validateClient && !(await config.validateClient(clientId, { scope }))) {
			throw new DeviceAuthError("invalid_client", "Unknown client");
		}
		const deviceCode = generateDeviceCode();
		const userCode = generateUserCode(segmentLength);
		const deviceHash = await sha256(deviceCode);
		const userCodeHash = await sha256(normaliseUserCode(userCode));

		const grant: StoredGrant = {
			state: "pending",
			userCodeHash,
			expiresAt: Date.now() + codeExpirySeconds * 1000,
			interval: baseInterval,
			clientId: request.clientId,
			scope: request.scope,
		};
		await save(deviceHash, grant);
		await storage.set(userKey(userCodeHash), deviceHash, codeExpirySeconds);
		await emit({ type: "device.code_issued", clientId: request.clientId });

		return {
			deviceCode,
			userCode,
			verificationUri: config.verificationUri,
			verificationUriComplete: buildCompleteUri(config.verificationUri, userCode),
			expiresIn: codeExpirySeconds,
			interval: baseInterval,
		};
	}

	async function checkAuthorization(deviceCode: string): Promise<DeviceAuthStatus> {
		const grant = await load(await sha256(deviceCode));
		if (!grant) return { status: "expired" };
		if (grant.state === "authorized" && grant.userId) {
			return { status: "authorized", userId: grant.userId };
		}
		if (grant.state === "denied") return { status: "denied" };
		return { status: "pending" };
	}

	async function resolve(
		userCode: string,
		actorId: string,
		next: GrantState,
		userId?: string,
	): Promise<StoredGrant> {
		const { deviceHash, grant } = await lookupByUserCode(userCode, actorId);
		if (grant.state !== "pending") {
			throw new DeviceAuthError("already_handled", `Device code already ${grant.state}`);
		}
		// One decision wins when an approval and a denial arrive together.
		if ((await storage.incr(`decision:${deviceHash}`, codeExpirySeconds)).count > 1) {
			throw new DeviceAuthError("already_handled", "Device code already handled");
		}
		grant.state = next;
		grant.userId = userId;
		await save(deviceHash, grant);
		return grant;
	}

	async function lookup(
		userCode: string,
		actorId: string,
	): Promise<{ clientId?: string; scope?: string }> {
		const { grant } = await lookupByUserCode(userCode, actorId);
		if (grant.state !== "pending") {
			throw new DeviceAuthError("already_handled", `Device code already ${grant.state}`);
		}
		return { clientId: grant.clientId, scope: grant.scope };
	}

	async function authorize(userCode: string, userId: string): Promise<void> {
		const grant = await resolve(userCode, userId, "authorized", userId);
		await emit({ type: "device.approved", userId, clientId: grant.clientId });
	}

	async function deny(userCode: string, actorId = "anonymous"): Promise<void> {
		const grant = await resolve(userCode, actorId, "denied");
		await emit({
			type: "device.denied",
			userId: actorId === "anonymous" ? undefined : actorId,
			clientId: grant.clientId,
		});
	}

	async function handleCode(request: Request): Promise<Response> {
		const body = await parseBody(request);
		let res: DeviceCodeResponse;
		try {
			res = await requestCode({ clientId: str(body.client_id), scope: str(body.scope, 512) });
		} catch (err) {
			if (err instanceof DeviceAuthError) return oauthError(err.code, err.message);
			throw err;
		}
		return json({
			device_code: res.deviceCode,
			user_code: res.userCode,
			verification_uri: res.verificationUri,
			verification_uri_complete: res.verificationUriComplete,
			expires_in: res.expiresIn,
			interval: res.interval,
		});
	}

	async function handleToken(request: Request): Promise<Response> {
		const body = await parseBody(request);
		const deviceCode = str(body.device_code, 512);
		const grantType = str(body.grant_type);
		if (grantType && grantType !== DEVICE_CODE_GRANT_TYPE) {
			return oauthError("unsupported_grant_type", `grant_type must be ${DEVICE_CODE_GRANT_TYPE}`);
		}
		if (!deviceCode) return oauthError("invalid_request", "Missing device_code");

		const deviceHash = await sha256(deviceCode);
		const grant = await load(deviceHash);
		if (!grant) return oauthError("expired_token", "The device code has expired");

		if (grant.clientId && str(body.client_id) !== grant.clientId) {
			return oauthError("invalid_grant", "client_id does not match this device code");
		}

		// slow_down lives beside the grant: a poll that rewrote it could undo a decision.
		const steps = Number.parseInt((await storage.get(slowKey(deviceHash))) ?? "0", 10);
		const windowSeconds = Math.max(grant.interval + steps * SLOW_DOWN_STEP_SECONDS - 1, 1);
		const { count } = await storage.incr(`poll:${deviceHash}`, windowSeconds);
		if (count > 1) {
			const slowed = await storage.incr(slowKey(deviceHash), codeExpirySeconds);
			const interval = grant.interval + slowed.count * SLOW_DOWN_STEP_SECONDS;
			return oauthError("slow_down", "Polling too frequently", 400, { interval });
		}

		if (grant.state === "pending") {
			return oauthError("authorization_pending", "The user has not yet authorized the device");
		}
		if (grant.state === "denied") {
			await destroy(deviceHash, grant);
			return oauthError("access_denied", "The user denied the authorization request");
		}

		// Authorized: only the first poller to claim the grant gets a token.
		const claim = await storage.incr(`claim:${deviceHash}`, codeExpirySeconds);
		if (claim.count > 1 || !grant.userId) {
			return oauthError("expired_token", "The device code has already been used");
		}
		await destroy(deviceHash, grant);

		const userId = grant.userId;
		const base = { authorized: true, user_id: userId };
		if (!config.issueToken) return json(base);

		let token: DeviceTokenGrant;
		try {
			token = await config.issueToken(userId, { clientId: grant.clientId, scope: grant.scope });
		} catch (err) {
			// The sign-in gate wants a second factor or a password change first:
			// hand the device the challenge instead of a token.
			if (err instanceof SignInGateError) return signInGateResponse(err);
			throw err;
		}
		await emit({ type: "device.token_issued", userId, clientId: grant.clientId });
		// `null` means the issued token does not enforce the scope, so do not claim it.
		const scope = token.scope === undefined ? grant.scope : token.scope;
		return json({
			...base,
			access_token: token.accessToken,
			token_type: token.tokenType ?? "Bearer",
			...(token.expiresIn !== undefined ? { expires_in: token.expiresIn } : {}),
			...(token.refreshToken ? { refresh_token: token.refreshToken } : {}),
			...(scope ? { scope } : {}),
		});
	}

	/** Signed-in, same-origin JSON callers only. Answers with the refusal otherwise. */
	async function approver(
		request: Request,
		opts: { user?: { id: string } | null },
	): Promise<{ id: string } | Response> {
		// Cross-site approval would let an attacker bind a victim's session to
		// the attacker's device code. Browsers always send Origin on cross-site POSTs.
		const origin = request.headers.get("origin");
		if (origin && !allowedOrigins.has(origin)) {
			return oauthError("access_denied", "Cross-origin approval is not allowed", 403);
		}
		// JSON only: a non-simple content type forces a CORS preflight.
		if (!(request.headers.get("content-type") ?? "").includes("application/json")) {
			return oauthError("invalid_request", "Content-Type must be application/json");
		}

		const user =
			opts.user !== undefined
				? opts.user
				: config.resolveUser
					? await config.resolveUser(request)
					: null;
		if (!user) {
			return oauthError("login_required", "Sign in to approve this device", 401);
		}
		return user;
	}

	function decisionError(err: unknown): Response {
		if (err instanceof DeviceAuthError) {
			const status = err.code === "too_many_attempts" ? 429 : 400;
			return oauthError("invalid_request", err.message, status);
		}
		return oauthError("server_error", "Authorization failed", 500);
	}

	async function handleLookup(
		request: Request,
		opts: { user?: { id: string } | null },
	): Promise<Response> {
		const user = await approver(request, opts);
		if (user instanceof Response) return user;
		const userCode = str((await parseBody(request)).user_code, 64);
		if (!userCode) return oauthError("invalid_request", "Missing user_code");
		try {
			const grant = await lookup(userCode, user.id);
			return json({ client_id: grant.clientId ?? null, scope: grant.scope ?? null });
		} catch (err) {
			return decisionError(err);
		}
	}

	async function handleAuthorize(
		request: Request,
		opts: { user?: { id: string } | null },
	): Promise<Response> {
		const user = await approver(request, opts);
		if (user instanceof Response) return user;

		const body = await parseBody(request);
		const userCode = str(body.user_code, 64);
		const action = str(body.action) ?? "approve";
		if (!userCode) return oauthError("invalid_request", "Missing user_code");
		if (action !== "approve" && action !== "deny") {
			return oauthError("invalid_request", "action must be approve or deny");
		}

		try {
			if (action === "deny") {
				await deny(userCode, user.id);
				return json({ denied: true });
			}
			await authorize(userCode, user.id);
			return json({ authorized: true });
		} catch (err) {
			return decisionError(err);
		}
	}

	async function handleRequest(
		request: Request,
		opts: { user?: { id: string } | null } = {},
	): Promise<Response | null> {
		const { pathname } = new URL(request.url);
		if (request.method !== "POST") return null;
		if (pathname.endsWith("/auth/device/code")) return handleCode(request);
		if (pathname.endsWith("/auth/device/token")) return handleToken(request);
		if (pathname.endsWith("/auth/device/lookup")) return handleLookup(request, opts);
		if (pathname.endsWith("/auth/device/authorize")) return handleAuthorize(request, opts);
		return null;
	}

	return { requestCode, checkAuthorization, lookup, authorize, deny, handleRequest };
}

export type DeviceAuthPluginConfig = Omit<DeviceAuthConfig, "resolveUser">;

/** Mounts the device endpoints on TheAuth. Approval uses the signed-in session user. */
export function deviceAuth(config: DeviceAuthPluginConfig): TheAuthPlugin {
	return {
		id: "theauth-device-auth",

		async init(ctx): Promise<undefined> {
			const sessionManager = ctx.sessionManager;
			const mod = createDeviceAuthModule({
				...config,
				storage: config.storage ?? ctx.secondaryStorage?.for("deviceCodes"),
				issueToken:
					config.issueToken ??
					(sessionManager
						? async (userId, grant) => {
								if (ctx.signInGate) {
									const decision = await ctx.signInGate.evaluate({ userId, method: "device" });
									if (decision.action !== "allow") throw new SignInGateError(decision);
								}
								const { session, token } = await sessionManager.create(userId, {
									source: "device",
									clientId: grant.clientId ?? null,
								});
								return {
									accessToken: token,
									// A session token carries the user's full access, whatever was asked for.
									scope: null,
									expiresIn: Math.max(
										Math.floor((session.expiresAt.getTime() - Date.now()) / 1000),
										1,
									),
								};
							}
						: undefined),
			});

			const delegate = async (request: Request, user?: { id: string } | null): Promise<Response> =>
				(await mod.handleRequest(request, { user })) ??
				new Response(JSON.stringify({ error: "not_found" }), {
					status: 404,
					headers: { "Content-Type": "application/json" },
				});

			ctx.addEndpoint({
				method: "POST",
				path: "/auth/device/code",
				metadata: {
					description: "Request a device code and user code for the device authorization flow",
					rateLimit: { window: 60, max: 30 },
				},
				handler: (request) => delegate(request),
			});

			ctx.addEndpoint({
				method: "POST",
				path: "/auth/device/token",
				metadata: { description: "Poll for device authorization status (RFC 8628)" },
				handler: (request) => delegate(request),
			});

			ctx.addEndpoint({
				method: "POST",
				path: "/auth/device/lookup",
				metadata: {
					description: "Signed-in user reads the client and scope behind a user code",
					rateLimit: { window: 60, max: 30 },
				},
				handler: async (request, endpointCtx) =>
					delegate(request, await endpointCtx.getUser(request)),
			});

			ctx.addEndpoint({
				method: "POST",
				path: "/auth/device/authorize",
				metadata: {
					description: "Signed-in user approves or denies a device authorization request",
					rateLimit: { window: 60, max: 30 },
				},
				async handler(request, endpointCtx) {
					// An approval hands the device a full length session.
					if (await isImpersonationRequest(request, ctx.sessionManager)) {
						return new Response(JSON.stringify({ error: "access_denied" }), {
							status: 403,
							headers: { "Content-Type": "application/json" },
						});
					}
					return delegate(request, await endpointCtx.getUser(request));
				},
			});

			return undefined;
		},
	};
}
