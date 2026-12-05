/**
 * Per user budget for authenticator code guesses. Six digits are searchable without one, so the
 * HTTP routes and the sign-in gate spend from the same counter.
 */

import type { SecondaryStorage } from "../storage/types.js";

export interface TotpAttemptLimit {
	/** Guesses allowed in one window without a correct code. */
	max: number;
	/** Window length in seconds. */
	window: number;
}

const DEFAULT_LIMIT: TotpAttemptLimit = { max: 5, window: 300 };

export interface TotpAttempts {
	/**
	 * Run one code check against the user's budget. The guess is spent before the check, so
	 * parallel requests cannot overrun it, and a correct code clears the count.
	 */
	guard: <T>(
		userId: string,
		check: () => Promise<T>,
		passed: (result: T) => boolean,
	) => Promise<{ limited: false; result: T } | { limited: true; retryAfter: number }>;
	/** Forget the user's count. */
	clear: (userId: string) => Promise<void>;
}

export function createTotpAttempts(
	storage: SecondaryStorage,
	limit: TotpAttemptLimit = DEFAULT_LIMIT,
	/** Namespace, so other code checks can spend their own budget on the same storage. */
	prefix = "totp-code",
): TotpAttempts {
	const key = (userId: string): string => `${prefix}:${userId}`;
	const clear = (userId: string): Promise<void> => storage.delete(key(userId));

	return {
		clear,
		async guard(userId, check, passed) {
			const { count, expiresAt } = await storage.incr(key(userId), limit.window);
			if (count > limit.max) {
				const retryAfter = Math.max(Math.ceil((expiresAt - Date.now()) / 1000), 1);
				return { limited: true, retryAfter };
			}
			const result = await check();
			if (passed(result)) await clear(userId);
			return { limited: false, result };
		},
	};
}

export function tooManyTotpAttempts(retryAfter: number): Response {
	return new Response(
		JSON.stringify({ error: "Too many attempts. Try again later.", code: "TOTP_RATE_LIMITED" }),
		{
			status: 429,
			headers: { "Content-Type": "application/json", "Retry-After": String(retryAfter) },
		},
	);
}
