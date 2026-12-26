/** In-memory limiter for failed SSO login attempts. */

import { SSO_ERROR, SsoError } from "./sso-types.js";

interface RateLimitEntry {
	timestamps: number[];
}

export class RateLimiter {
	private readonly entries = new Map<string, RateLimitEntry>();
	private readonly maxAttempts: number;
	private readonly windowMs: number;

	constructor(maxAttempts: number, windowSeconds: number) {
		this.maxAttempts = maxAttempts;
		this.windowMs = windowSeconds * 1000;
	}

	private recent(key: string): number[] {
		const now = Date.now();
		return (this.entries.get(key)?.timestamps ?? []).filter((t) => now - t < this.windowMs);
	}

	/** True once `key` has used up its failed attempts for the window. */
	blocked(key: string): boolean {
		return this.recent(key).length >= this.maxAttempts;
	}

	fail(key: string): void {
		this.entries.set(key, { timestamps: [...this.recent(key), Date.now()] });
	}

	prune(): void {
		const now = Date.now();
		for (const [key, entry] of this.entries) {
			entry.timestamps = entry.timestamps.filter((t) => now - t < this.windowMs);
			if (entry.timestamps.length === 0) {
				this.entries.delete(key);
			}
		}
	}
}

/**
 * Runs a login check counting failures only, so nobody can use up a tenant's budget for others.
 * A known client is refused up front once over budget. Without one, a valid response still passes.
 */
export async function limitFailures<T>(
	limiter: RateLimiter,
	connectionKey: string,
	clientKey: string | undefined,
	onLimited: () => void,
	run: () => Promise<T>,
): Promise<T> {
	const key = clientKey ? `${connectionKey}:${clientKey}` : connectionKey;
	const refuse = (): never => {
		onLimited();
		throw new SsoError(
			SSO_ERROR.RATE_LIMITED,
			"Too many SSO login attempts. Please try again later.",
		);
	};
	if (clientKey && limiter.blocked(key)) refuse();
	try {
		return await run();
	} catch (err) {
		if (limiter.blocked(key)) refuse();
		limiter.fail(key);
		throw err;
	}
}
