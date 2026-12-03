/**
 * Scoping for self service API keys. A signed-in user must not mint a key stronger than the user
 * is. Without a `grantablePermissions` resolver the grants are unknown, so an HTTP request may only
 * ask for an empty permission list. Server code that calls `create()` directly is not capped.
 */

export interface ApiKeyScopeConfig {
	/**
	 * Returns the permissions the user holds. A key made over HTTP can only carry permissions covered
	 * by this list. `*` covers everything, `ns:*` covers `ns:` followed by anything.
	 */
	grantablePermissions?: (userId: string) => readonly string[] | Promise<readonly string[]>;
	/** Return true for users who may mint keys with any permission, for example platform admins. */
	adminOverride?: (userId: string) => boolean | Promise<boolean>;
}

/** True when `granted` (an exact permission or a `*` pattern) covers `requested`. */
export function permissionCovers(granted: string, requested: string): boolean {
	if (granted === "*" || granted === requested) return true;
	if (!granted.endsWith(":*")) return false;
	return requested.startsWith(granted.slice(0, -1));
}

export type ScopeCheck = { ok: true } | { ok: false; denied: string[] };

/** Check a self service request against the caller's grants. */
export async function checkKeyPermissions(
	userId: string,
	requested: readonly string[],
	config: ApiKeyScopeConfig,
): Promise<ScopeCheck> {
	if (requested.length === 0) return { ok: true };
	if (config.adminOverride && (await config.adminOverride(userId)) === true) return { ok: true };
	const grants = config.grantablePermissions ? await config.grantablePermissions(userId) : [];
	const denied = requested.filter((p) => !grants.some((g) => permissionCovers(g, p)));
	return denied.length === 0 ? { ok: true } : { ok: false, denied };
}

/** Parse an untrusted `permissions` value: an array of non-empty strings, else null. */
export function parsePermissionList(value: unknown): string[] | null {
	if (!Array.isArray(value)) return null;
	if (!value.every((p) => typeof p === "string" && p.length > 0)) return null;
	return value as string[];
}
