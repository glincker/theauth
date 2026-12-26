import { isPermissionSubset, resourcesOverlap } from "../delegation/subset.js";
import type { ResourceMatching } from "../policy/resource-match.js";
import type { Permission, PermissionConstraints } from "../types.js";

/** Permissions a caller may hand out: a list that acts as a ceiling, or `"any"` for no limit. */
export type GrantablePermissions = Permission[] | "any";

/**
 * Which permissions a signed-in user may put on their own agents. A list is a ceiling: a grant passes when the
 * list covers it. A function decides per user. `"any"` lets every user grant anything, which is only right
 * when permissions protect nothing the user could not already reach. Unset means no grants.
 */
export type GrantablePermissionsOption =
	| GrantablePermissions
	| ((caller: { id: string }) => GrantablePermissions | Promise<GrantablePermissions>);

/** Structural equality of JSON values, whatever the key order. */
function sameJson(a: unknown, b: unknown): boolean {
	if (a === b) return true;
	if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false;
	if (Array.isArray(a) !== Array.isArray(b)) return false;
	const left = a as Record<string, unknown>;
	const right = b as Record<string, unknown>;
	const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
	return [...keys].every((key) => sameJson(left[key], right[key]));
}

function restrictions(p: Permission): Array<[string, unknown]> {
	const entries: Array<[string, unknown]> = Object.entries(
		p.constraints ?? ({} as PermissionConstraints),
	);
	if (p.relation !== undefined) entries.push(["relation", p.relation]);
	return entries.filter(([, value]) => value !== undefined);
}

function carries(p: Permission, rule: Permission): boolean {
	const own = new Map(restrictions(p));
	return restrictions(rule).every(([key, value]) => sameJson(own.get(key), value));
}

function actionsOverlap(a: Permission, b: Permission): boolean {
	if (a.actions.includes("*") || b.actions.includes("*")) return true;
	return a.actions.some((action) => b.actions.includes(action));
}

/**
 * True when `requested` grants nothing beyond `ceiling`. Constraints count, and the first matching permission
 * decides a call, so a requested permission that touches a constrained rule must carry the same constraints
 * or come after an unchanged copy of that rule.
 */
export function coversGrant(
	ceiling: Permission[],
	requested: Permission[],
	mode: ResourceMatching = "colon",
): boolean {
	if (sameJson(ceiling, requested)) return true;
	if (!isPermissionSubset(ceiling, requested, mode)) return false;
	return ceiling.every((rule) => {
		if (restrictions(rule).length === 0) return true;
		const copy = requested.findIndex((p) => sameJson(p, rule));
		const ahead = copy === -1 ? requested : requested.slice(0, copy);
		return ahead.every(
			(p) =>
				!resourcesOverlap(rule.resource, p.resource, mode) ||
				!actionsOverlap(rule, p) ||
				carries(p, rule),
		);
	});
}

/** Whether `caller` may grant `requested`, given what the agent already holds. Any failure is a refusal. */
export async function mayGrant(
	option: GrantablePermissionsOption | undefined,
	caller: { id: string },
	requested: Permission[],
	current: Permission[] = [],
	mode: ResourceMatching = "colon",
): Promise<boolean> {
	if (requested.length === 0 || coversGrant(current, requested, mode)) return true;
	try {
		const ceiling = typeof option === "function" ? await option(caller) : option;
		if (ceiling === "any") return true;
		if (!Array.isArray(ceiling)) return false;
		return (
			coversGrant(ceiling, requested, mode) ||
			coversGrant([...ceiling, ...current], requested, mode)
		);
	} catch {
		return false;
	}
}
