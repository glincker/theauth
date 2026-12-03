/** External provider mode against a backend with persistent sessions (theAuth or theauth-go). */

import type { RefreshSessionResult } from "@glinr/theauth-client";
import { createSessionRefresher, SESSION_EXPIRED_CODE } from "@glinr/theauth-client";
import { AUTH_ERROR_CODES, serverCodeOf } from "./rotation.js";
import type { RotateErrorCode, RotateResult } from "./types.js";

/** The refresh route's codes, in the terms rotation already reports. */
export const PERSISTENT_CODES: Readonly<Record<string, RotateErrorCode>> = {
	remember_invalid: "token_not_found",
	remember_expired: "token_expired",
	remember_reused: "token_reuse",
	refresh_denied: "family_revoked",
};

export async function isSessionExpired(response: Response): Promise<boolean> {
	if (response.status !== 401) return false;
	try {
		return serverCodeOf(await response.clone().json()) === SESSION_EXPIRED_CODE;
	} catch {
		return false;
	}
}

function toRefreshResult(result: RotateResult): RefreshSessionResult {
	if (result.success) {
		return {
			success: true,
			rotated: result.rotated !== false,
			sessionExpiresAt: result.accessTokenExpiresAt.toISOString(),
		};
	}
	const ended = AUTH_ERROR_CODES.has(result.code);
	const status = ended ? 401 : result.code === "network_error" ? 0 : 503;
	return {
		success: false,
		error: result.message,
		code: result.code,
		status,
		sessionEnded: ended,
	};
}

/** `refreshSession` and a retrying `fetch`, both through the provider's single rotation. */
export function externalSession(rotate: () => Promise<RotateResult>) {
	const refreshSession = async () => toRefreshResult(await rotate());
	const { fetch } = createSessionRefresher({}, { through: refreshSession });
	return { refreshSession, authFetch: fetch as typeof globalThis.fetch };
}

/** Adds an explicit "keep me signed in" choice to the login redirect. */
export function loginUrl(url: string, remember: boolean | undefined): string {
	if (remember === undefined) return url;
	return `${url}${url.includes("?") ? "&" : "?"}remember=${remember ? 1 : 0}`;
}

/** A refresh that kept a live session has nothing new to wait for until that session ends. */
export function nextRotationAt(
	result: { accessTokenExpiresAt: Date; rotated?: boolean },
	leadMs: number,
): number {
	const expires = result.accessTokenExpiresAt.getTime();
	if (result.rotated !== false) return expires;
	return Math.max(expires, Date.now() + 5_000) + leadMs + 1_000;
}
