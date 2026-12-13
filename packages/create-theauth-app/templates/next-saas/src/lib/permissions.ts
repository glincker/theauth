import type { Permission } from "@glinr/theauth";

/** What a signed-in user may grant their own agents. Replace it with your app's resources. */
export const AGENT_PERMISSION: Permission = { resource: "notes:*", actions: ["read"] };

export function isAllowedGrant(permissions: Permission[]): boolean {
	return permissions.every(
		(p) =>
			p.resource === AGENT_PERMISSION.resource &&
			p.relation === undefined &&
			p.actions.every((action) => AGENT_PERMISSION.actions.includes(action)),
	);
}
