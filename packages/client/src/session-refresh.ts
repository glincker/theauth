/**
 * Trades the remember cookie for a new session (`POST /auth/session/refresh`) and retries a
 * request once when the server answers `session_expired`. A server without persistent
 * sessions never sends that code, so nothing here runs against one.
 */
import type { SessionStorageLike } from "./session-store.js";
import type { LockManagerLike } from "./tab-lock.js";
import { defaultLocks, withTabLock } from "./tab-lock.js";
import type { SyncOptions } from "./tab-sync.js";

export const SESSION_EXPIRED_CODE = "session_expired";

const DEFAULT_TIMEOUT_MS = 15_000;

/** Codes that mean this device cannot be refreshed any more. */
const ENDED_CODES = new Set([
	"remember_invalid",
	"remember_expired",
	"remember_reused",
	"refresh_denied",
]);

export type RefreshSessionResult =
	| { success: true; rotated: boolean; sessionExpiresAt?: string; rememberExpiresAt?: string }
	| {
			success: false;
			error: string;
			code?: string;
			/** HTTP status, or 0 when the request never got an answer. */
			status: number;
			/** True only when the server said the device is over. Never for network errors or 5xx. */
			sessionEnded: boolean;
	  };

export interface TabOptions extends SyncOptions {
	/** `null` forces the storage lease fallback. Default `navigator.locks`. */
	locks?: LockManagerLike | null;
	/** Abort a refresh after this long, so it cannot hold the lock forever. Default 15000. */
	refreshTimeoutMs?: number;
}

export interface SessionRefresherOptions {
	/** Route prefix of the theAuth handler. Default `/api/theauth`. */
	basePath?: string;
	/** The refresh route under `basePath`. Default `/auth/session/refresh`. */
	refreshPath?: string;
	fetch?: typeof fetch;
	/** Used for the lease when `navigator.locks` is unavailable. */
	storage?: SessionStorageLike;
	tabs?: TabOptions;
}

export interface SessionRefresher {
	/** One request at a time per tab and, with locks, across tabs. Never throws. */
	refresh(): Promise<RefreshSessionResult>;
	/**
	 * `fetch` that refreshes and retries once on a 401 with code `session_expired`. If the
	 * refresh hits a network error it throws, and a 429 or 5xx is returned in place of the
	 * 401, so a caller never mistakes an outage for a sign-out.
	 */
	fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface RefresherHooks {
	/** Runs after a successful refresh. */
	onRefreshed?: (result: { rotated: boolean }) => void;
	/** Runs the refresh in place of the plain one, so a store can update itself. */
	through?: (refresh: () => Promise<RefreshSessionResult>) => Promise<RefreshSessionResult>;
	/** The bearer token in use, so a retry can drop it in favor of the new cookie. */
	staleToken?: () => string | undefined;
}

interface WireError {
	code?: unknown;
	message?: unknown;
}

interface ErrorBody {
	code?: unknown;
	error?: WireError;
}

/** Core routes answer `{ error: { code } }`, the plugin router `{ error, code }`. */
export async function errorCodeOf(response: Response): Promise<string | undefined> {
	let body: ErrorBody | null;
	try {
		body = (await response.clone().json()) as ErrorBody | null;
	} catch {
		return undefined;
	}
	const code = body?.error?.code ?? body?.code;
	return typeof code === "string" ? code : undefined;
}

const optional = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

async function parse(res: Response): Promise<RefreshSessionResult> {
	const body = (await res.json().catch(() => null)) as {
		ok?: unknown;
		rotated?: unknown;
		sessionExpiresAt?: unknown;
		rememberExpiresAt?: unknown;
		error?: WireError;
		code?: unknown;
		message?: unknown;
	} | null;
	if (res.ok && body?.ok === true) {
		return {
			success: true,
			rotated: body.rotated === true,
			sessionExpiresAt: optional(body.sessionExpiresAt),
			rememberExpiresAt: optional(body.rememberExpiresAt),
		};
	}
	// theauth-go answers `{ code, message }`, the TypeScript handler nests them under `error`.
	const code = optional(body?.error?.code ?? body?.code);
	return {
		success: false,
		error: optional(body?.error?.message ?? body?.message) ?? `Refresh failed (${res.status})`,
		...(code && { code }),
		status: res.status,
		sessionEnded: (res.status === 401 || res.status === 403) && ENDED_CODES.has(code ?? ""),
	};
}

const isTransient = (status: number): boolean => status === 429 || status >= 500;

/** A scan, not `/\/+$/`, which backtracks quadratically on long runs of slashes. */
export function trimTrailingSlashes(value: string): string {
	let end = value.length;
	while (value[end - 1] === "/") end--;
	return value.slice(0, end);
}

export function createSessionRefresher(
	options: SessionRefresherOptions = {},
	hooks: RefresherHooks = {},
): SessionRefresher {
	const base = trimTrailingSlashes(options.basePath ?? "/api/theauth");
	const doFetch = options.fetch ?? ((...args: Parameters<typeof fetch>) => fetch(...args));
	const route = `${base}${options.refreshPath ?? "/auth/session/refresh"}`;
	const tabs = options.tabs ?? {};
	const timeoutMs = tabs.refreshTimeoutMs ?? DEFAULT_TIMEOUT_MS;
	let inFlight: Promise<RefreshSessionResult> | null = null;

	async function send(): Promise<RefreshSessionResult> {
		const ctl = typeof AbortController === "undefined" ? null : new AbortController();
		const timer = ctl && setTimeout(() => ctl.abort(), timeoutMs);
		try {
			const res = await doFetch(route, {
				method: "POST",
				credentials: "include",
				...(ctl && { signal: ctl.signal }),
			});
			return await parse(res);
		} catch (err) {
			const error = err instanceof Error ? err.message : "Network error";
			return { success: false, error, status: 0, sessionEnded: false };
		} finally {
			if (timer) clearTimeout(timer);
		}
	}

	function refresh(): Promise<RefreshSessionResult> {
		inFlight ??= withTabLock(
			`theauth:refresh:${base}`,
			async () => {
				const result = await send();
				// Inside the lock, so the next tab sees the cleanup already done.
				if (result.success) hooks.onRefreshed?.(result);
				return result;
			},
			{
				locks: tabs.locks === undefined ? defaultLocks() : tabs.locks,
				storage: options.storage,
				leaseMs: timeoutMs,
			},
		).finally(() => {
			inFlight = null;
		});
		return inFlight;
	}

	return {
		refresh,
		async fetch(input, init) {
			// Clone before the first send: a body can only be read once.
			const spare = input instanceof Request ? input.clone() : input;
			const request: RequestInit = {
				...(!(input instanceof Request) && { credentials: "include" as const }),
				...init,
			};
			const response = await doFetch(input, request);
			if (response.status !== 401 || (await errorCodeOf(response)) !== SESSION_EXPIRED_CODE) {
				return response;
			}
			if (typeof ReadableStream !== "undefined" && request.body instanceof ReadableStream) {
				return response;
			}
			const stale = hooks.staleToken?.();
			const result = await (hooks.through ? hooks.through(refresh) : refresh());
			if (!result.success) {
				if (result.status === 0) throw new TypeError(result.error);
				if (!isTransient(result.status)) return response;
				return new Response(
					JSON.stringify({ error: { code: result.code, message: result.error } }),
					{ status: result.status, headers: { "Content-Type": "application/json" } },
				);
			}
			const headers = new Headers(
				request.headers ?? (spare instanceof Request ? spare.headers : undefined),
			);
			if (stale && headers.get("authorization") === `Bearer ${stale}`) {
				headers.delete("authorization");
			}
			return doFetch(spare, { ...request, headers });
		},
	};
}
