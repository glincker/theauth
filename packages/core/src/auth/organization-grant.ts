/** Who may hand out, change or take away an organization role over HTTP. */

import type { OrgModule } from "./organization.js";

type RoleSource = Pick<OrgModule, "getMember" | "getRoles" | "hasPermission">;

/** Nobody hands out more than they hold, and only an owner hands out `owner`. */
export async function mayGrantRole(
	org: RoleSource,
	orgId: string,
	actorId: string,
	roleName: string,
	permissions?: readonly string[],
): Promise<boolean> {
	if ((await org.getMember(orgId, actorId))?.role === "owner") return true;
	if (roleName === "owner") return false;
	const granted =
		permissions ?? (await org.getRoles(orgId)).find((r) => r.name === roleName)?.permissions;
	// An unknown role is not a role that grants nothing.
	if (!granted) return false;
	for (const permission of granted) {
		if (!(await org.hasPermission(orgId, actorId, permission))) return false;
	}
	return true;
}

/** A member may be changed only by someone who could have granted their current role. */
export async function mayManageMember(
	org: RoleSource,
	orgId: string,
	actorId: string,
	targetId: string,
): Promise<boolean> {
	const target = await org.getMember(orgId, targetId);
	return !target || mayGrantRole(org, orgId, actorId, target.role);
}
