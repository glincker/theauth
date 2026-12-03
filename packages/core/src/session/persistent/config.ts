/** Defaults and boot time validation of `auth.session.persistent`. */

import { serializeCookie } from "../cookie.js";
import type { PersistentSessionsConfig } from "./types.js";

const DAY_MS = 86_400_000;
const DEFAULT_IDLE_MS = 30 * DAY_MS;
const DEFAULT_ABSOLUTE_MS = 90 * DAY_MS;
const DEFAULT_GRACE_MS = 30_000;
const MAX_GRACE_MS = 300_000;
const MIN_SECRET_BYTES = 32;
const DEFAULT_COOKIE = "theauth_remember";
const DEFAULT_REFRESH_PER_MINUTE = 60;

export interface ResolvedPersistentConfig {
	secret: string;
	previousSecrets: string[];
	idleSeconds: number;
	absoluteSeconds: number;
	graceSeconds: number;
	cookieName: string;
	intentCookieName: string;
	refreshPerMinute: number;
	options: PersistentSessionsConfig;
}

function fail(message: string): never {
	throw new Error(`TheAuth: auth.session.persistent.${message}`);
}

function assertSecret(secret: unknown, label: string): void {
	if (typeof secret !== "string" || new TextEncoder().encode(secret).length < MIN_SECRET_BYTES) {
		fail(`${label} must be at least ${MIN_SECRET_BYTES} bytes`);
	}
}

function seconds(value: number, label: string): number {
	if (!Number.isFinite(value) || value < 1000) fail(`${label} must be at least 1000`);
	return Math.floor(value / 1000);
}

/** Throws on a nonsense combination, so a bad config stops the boot instead of a refresh. */
export function resolvePersistentConfig(
	options: PersistentSessionsConfig,
	sessionCookieName: string,
	sessionSeconds: number,
): ResolvedPersistentConfig {
	assertSecret(options.secret, "secret");
	const previousSecrets = options.previousSecrets ?? [];
	for (const previous of previousSecrets) assertSecret(previous, "previousSecrets entry");
	const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
	if (!Number.isFinite(graceMs) || graceMs < 0 || graceMs > MAX_GRACE_MS) {
		fail(`graceMs must be between 0 and ${MAX_GRACE_MS}`);
	}
	const cookieName = options.cookieName ?? DEFAULT_COOKIE;
	// Serializing once rejects a name no browser would accept.
	serializeCookie(cookieName, "", { secure: true });
	if (cookieName === sessionCookieName) fail("cookieName must differ from the session cookie name");
	const perMinute = options.refreshRateLimitPerMinute ?? DEFAULT_REFRESH_PER_MINUTE;
	if (!Number.isInteger(perMinute) || perMinute < 1) {
		fail("refreshRateLimitPerMinute must be a positive integer");
	}
	const idleSeconds = seconds(options.idleTimeoutMs ?? DEFAULT_IDLE_MS, "idleTimeoutMs");
	// A device is only seen when it refreshes, so a longer session would idle out an active user.
	if (idleSeconds <= sessionSeconds) {
		fail(`idleTimeoutMs must be longer than the session maxAge (${sessionSeconds} seconds)`);
	}
	return {
		secret: options.secret,
		previousSecrets,
		idleSeconds,
		absoluteSeconds: seconds(
			options.absoluteLifetimeMs ?? DEFAULT_ABSOLUTE_MS,
			"absoluteLifetimeMs",
		),
		graceSeconds: Math.floor(graceMs / 1000),
		cookieName,
		// Scoped to the auth path, so it cannot carry a __Host- prefix.
		intentCookieName: `${cookieName.replace(/^__Host-/, "__Secure-")}_intent`,
		refreshPerMinute: perMinute,
		options,
	};
}
