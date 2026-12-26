import { forbidden, resolveHandlerActor } from "./handler-guard.js";
import { mayGrantRole, mayManageMember } from "./organization-grant.js";
import { errorResponse, jsonResponse } from "./organization-helpers.js";
import type { OrgConfig, OrgModule } from "./organization-types.js";
import type { ModuleRequestDeps } from "./request-user.js";
import { impersonationRefused } from "./request-user.js";

/** The permission a route needs. Undefined means membership is enough. */
function requiredPermission(method: string, subPath: string): string | undefined {
	if (subPath === "") {
		if (method === "PATCH") return "org:manage";
		return method === "DELETE" ? "org:delete" : undefined;
	}
	if (subPath === "/invitations") return "members:invite";
	if (method === "POST" && (subPath === "/members" || subPath === "/invite")) {
		return "members:invite";
	}
	if (method === "POST" && subPath === "/roles") return "roles:manage";
	if (subPath.startsWith("/members/")) {
		if (method === "PATCH") return "members:roles";
		if (method === "DELETE") return "members:remove";
	}
	return undefined;
}

const isText = (value: unknown): value is string => typeof value === "string" && value !== "";

/** What the HTTP layer needs beyond the module functions. */
export interface OrgHandlerGuard {
	deps: ModuleRequestDeps;
	config: OrgConfig;
	/** Org and invited email of an invitation: revocation is limited to that org's admins, acceptance to that email. */
	invitationOf: (
		invitationId: string,
	) => Promise<{ orgId: string; email: string; role: string } | null>;
	/** Whether the user has proven control of their address. */
	mailboxProven: (userId: string) => Promise<boolean>;
	/** Email of a user, to match an invitation on accept. */
	userEmail: (userId: string) => Promise<string | null>;
}

const ATTACH_REFUSED = "Adding an existing user needs their consent: send an invitation instead";
const OWNER = "owner";

/**
 * HTTP request routing for the organization module.
 * Fails closed: without an authenticate resolver (and without `trustedServerUse`) every route answers 401.
 * With a resolver, the caller must be a member of the org to read it and hold the matching permission to change it, and ids
 * the caller could otherwise forge (owner, inviter, accepting user) are bound to the authenticated user.
 * Owner level stays with owners: only an owner grants the owner role, changes or removes another owner, or
 * deletes the org. An invitation can only be accepted by the user whose email it was sent to.
 */
export function createOrgHandlers(
	ctx: Omit<OrgModule, "handleRequest">,
	guard: OrgHandlerGuard,
): Pick<OrgModule, "handleRequest"> {
	const {
		get,
		getMember,
		addMember,
		create,
		list,
		update,
		remove,
		removeMember,
		updateMemberRole,
		getMembers,
		invite,
		listInvitations,
		hasPermission,
		getRoles,
		createRole,
		acceptInvitation,
		revokeInvitation,
	} = ctx;

	/** Null when allowed: a member, holding `permission` when one is named. `actor` null means trusted server use. */
	async function denyUnlessAllowed(
		orgId: string,
		actor: string | null,
		permission?: string,
	): Promise<Response | null> {
		if (actor === null) return null;
		const allowed = permission
			? await hasPermission(orgId, actor, permission)
			: (await getMember(orgId, actor)) !== null;
		return allowed ? null : forbidden();
	}

	/** True when the caller may act at owner level: trusted server use, or an owner of the org. */
	async function actsAsOwner(orgId: string, actor: string | null): Promise<boolean> {
		if (actor === null) return true;
		return (await getMember(orgId, actor))?.role === OWNER;
	}

	/** What the request body asks for, read from a clone so the route can still parse it. */
	async function requestedBody(
		request: Request,
	): Promise<{ role?: string; name?: string; permissions?: string[] }> {
		try {
			const body = (await request.clone().json()) as Record<string, unknown> | null;
			return {
				...(typeof body?.role === "string" && { role: body.role }),
				...(typeof body?.name === "string" && { name: body.name }),
				...(Array.isArray(body?.permissions) && { permissions: body.permissions as string[] }),
			};
		} catch {
			return {};
		}
	}

	async function requestedRole(request: Request): Promise<string | undefined> {
		return (await requestedBody(request)).role;
	}

	/** Nobody hands out, defines or takes away more than they hold. Null when allowed. */
	async function denyOutranking(
		request: Request,
		method: string,
		subPath: string,
		orgId: string,
		actor: string | null,
	): Promise<Response | null> {
		if (actor === null) return null;
		const ranks = { getMember, getRoles, hasPermission };
		const target = subPath.match(/^\/members\/([^/]+)$/)?.[1];
		const body = method === "POST" || method === "PATCH" ? await requestedBody(request) : {};
		let allowed = true;
		if (method === "POST" && subPath === "/roles" && body.name !== undefined) {
			allowed = await mayGrantRole(ranks, orgId, actor, body.name, body.permissions ?? []);
		} else if (method === "POST" && (subPath === "/members" || subPath === "/invite")) {
			allowed = body.role === undefined || (await mayGrantRole(ranks, orgId, actor, body.role));
		} else if (method === "PATCH" && target) {
			allowed =
				(await mayManageMember(ranks, orgId, actor, target)) &&
				(body.role === undefined || (await mayGrantRole(ranks, orgId, actor, body.role)));
		} else if (method === "DELETE" && target && target !== actor) {
			allowed = await mayManageMember(ranks, orgId, actor, target);
		}
		return allowed ? null : forbidden();
	}

	/** Owner-only operations inside an org, checked after membership. Null when allowed. */
	async function denyOwnerLevel(
		request: Request,
		method: string,
		subPath: string,
		orgId: string,
		actor: string | null,
	): Promise<Response | null> {
		if (actor === null) return null;
		const memberMatch = subPath.match(/^\/members\/([^/]+)$/);
		const target = memberMatch?.[1];
		let ownerOnly = false;
		if (method === "DELETE" && subPath === "") ownerOnly = true;
		else if (method === "POST" && (subPath === "/members" || subPath === "/invite")) {
			ownerOnly = (await requestedRole(request)) === OWNER;
		} else if (method === "PATCH" && target) {
			ownerOnly =
				(await requestedRole(request)) === OWNER ||
				(await getMember(orgId, target))?.role === OWNER;
		} else if (method === "DELETE" && target && target !== actor) {
			ownerOnly = (await getMember(orgId, target))?.role === OWNER;
		}
		if (ownerOnly && !(await actsAsOwner(orgId, actor))) return forbidden();
		return null;
	}

	async function handleRequest(request: Request, actor: string | null): Promise<Response | null> {
		const url = new URL(request.url);
		const { pathname } = url;
		const method = request.method.toUpperCase();

		if (method === "POST" && pathname === "/auth/org") {
			try {
				const body = (await request.json()) as {
					name: string;
					slug: string;
					ownerId: string;
					metadata?: Record<string, unknown>;
				};
				if (!isText(body.name)) return errorResponse("name must be a non-empty string", 400);
				if (actor !== null) {
					if (body.ownerId !== undefined && body.ownerId !== actor) return forbidden();
					body.ownerId = actor;
				}
				const org = await create(body);
				return jsonResponse(org, 201);
			} catch (err) {
				return errorResponse(err instanceof Error ? err.message : "Unknown error", 400);
			}
		}

		const userOrgMatch = pathname.match(/^\/auth\/org\/user\/([^/]+)$/);
		if (method === "GET" && userOrgMatch) {
			const userId = userOrgMatch[1];
			if (!userId) return errorResponse("Missing userId", 400);
			if (actor !== null && userId !== actor) return forbidden();
			const orgs = await list(userId);
			return jsonResponse(orgs);
		}

		// Routes with orgId: /auth/org/:orgId or /auth/org/:orgId/...
		const orgBaseMatch = pathname.match(/^\/auth\/org\/([^/]+)(\/.*)?$/);
		if (!orgBaseMatch) return null;

		const orgId = orgBaseMatch[1];
		if (!orgId) return null;

		const subPath = orgBaseMatch[2] ?? "";

		// Reads need membership, changes need the matching permission, and anyone may leave.
		// Pending invitation ids work as bearer links, so listing them counts as inviting.
		const selfRemoval = method === "DELETE" && subPath === `/members/${actor}`;
		const needed = selfRemoval ? undefined : requiredPermission(method, subPath);
		const denied =
			(await denyUnlessAllowed(orgId, actor, needed)) ??
			(await denyOwnerLevel(request, method, subPath, orgId, actor)) ??
			(await denyOutranking(request, method, subPath, orgId, actor));
		if (denied) return denied;

		if (method === "GET" && subPath === "") {
			const org = await get(orgId);
			if (!org) return errorResponse("Organization not found", 404);
			return jsonResponse(org);
		}

		if (method === "PATCH" && subPath === "") {
			try {
				const body = (await request.json()) as {
					name?: string;
					metadata?: Record<string, unknown>;
				};
				if (body.name !== undefined && !isText(body.name)) {
					return errorResponse("name must be a non-empty string", 400);
				}
				const org = await update(orgId, body);
				return jsonResponse(org);
			} catch (err) {
				return errorResponse(err instanceof Error ? err.message : "Unknown error", 400);
			}
		}

		if (method === "DELETE" && subPath === "") {
			try {
				await remove(orgId);
				return jsonResponse({ success: true });
			} catch (err) {
				return errorResponse(err instanceof Error ? err.message : "Unknown error", 400);
			}
		}

		if (method === "POST" && subPath === "/members") {
			try {
				const body = (await request.json()) as { userId: string; role: string };
				if (!isText(body.userId) || !isText(body.role)) {
					return errorResponse("userId and role must be non-empty strings", 400);
				}
				// A null actor is trusted server use, which has done its own authorization.
				if (actor !== null) {
					const attach = { orgId, userId: body.userId, role: body.role, actorId: actor };
					if ((await guard.config.authorizeMemberAttach?.(attach)) !== true) {
						return errorResponse(ATTACH_REFUSED, 403);
					}
				}
				const member = await addMember(orgId, body.userId, body.role);
				return jsonResponse(member, 201);
			} catch (err) {
				return errorResponse(err instanceof Error ? err.message : "Unknown error", 400);
			}
		}

		if (method === "GET" && subPath === "/members") {
			const members = await getMembers(orgId);
			return jsonResponse(members);
		}

		const memberMatch = subPath.match(/^\/members\/([^/]+)$/);
		if (method === "PATCH" && memberMatch) {
			const userId = memberMatch[1];
			if (!userId) return errorResponse("Missing userId", 400);
			try {
				const body = (await request.json()) as { role: string };
				if (!isText(body.role)) return errorResponse("role must be a non-empty string", 400);
				const member = await updateMemberRole(orgId, userId, body.role);
				return jsonResponse(member);
			} catch (err) {
				return errorResponse(err instanceof Error ? err.message : "Unknown error", 400);
			}
		}

		if (method === "DELETE" && memberMatch) {
			const userId = memberMatch[1];
			if (!userId) return errorResponse("Missing userId", 400);
			await removeMember(orgId, userId);
			return jsonResponse({ success: true });
		}

		if (method === "POST" && subPath === "/invite") {
			try {
				const body = (await request.json()) as Record<string, unknown> | null;
				const { email, role } = body ?? {};
				const invitedBy = actor ?? body?.invitedBy;
				if (!isText(email) || !isText(role) || !isText(invitedBy)) {
					return errorResponse("email and role must be non-empty strings", 400);
				}
				// Never spread the body: the organization is the one authorized from the path.
				const invitation = await invite({ orgId, email, role, invitedBy });
				return jsonResponse(invitation, 201);
			} catch (err) {
				return errorResponse(err instanceof Error ? err.message : "Unknown error", 400);
			}
		}

		if (method === "GET" && subPath === "/invitations") {
			const invitations = await listInvitations(orgId);
			return jsonResponse(invitations);
		}

		const permMatch = subPath.match(/^\/permissions\/([^/]+)\/([^/]+)$/);
		if (method === "GET" && permMatch) {
			const userId = permMatch[1];
			const permission = permMatch[2];
			if (!userId || !permission) return errorResponse("Missing userId or permission", 400);
			const aboutSelf = actor === null || userId === actor;
			if (!aboutSelf && !(await hasPermission(orgId, actor, "members:invite"))) return forbidden();
			const allowed = await hasPermission(orgId, userId, permission);
			return jsonResponse({ allowed });
		}

		if (method === "POST" && subPath === "/roles") {
			try {
				const body = (await request.json()) as Record<string, unknown> | null;
				const { name, permissions } = body ?? {};
				// The grant check above reads these fields only when they have these types.
				if (!isText(name) || !Array.isArray(permissions) || !permissions.every(isText)) {
					return errorResponse("name and permissions must be strings", 400);
				}
				const role = await createRole(orgId, { name, permissions });
				return jsonResponse(role, 201);
			} catch (err) {
				return errorResponse(err instanceof Error ? err.message : "Unknown error", 400);
			}
		}

		if (method === "GET" && subPath === "/roles") {
			const roles = await getRoles(orgId);
			return jsonResponse(roles);
		}

		return null;
	}

	// POST /auth/org/invite/:invitationId/accept and DELETE /auth/org/invite/:invitationId
	// are matched inside handleRequest via a secondary pass when orgId catches "invite"
	// We need a top-level check before the orgId route for invite-specific paths.

	/** The signed-in user is the one the invitation was sent to (emails compared case-insensitively). An unknown invitation passes so accept reports it. */
	async function invitedActor(invitationId: string, actor: string): Promise<boolean> {
		const invitation = await guard.invitationOf(invitationId);
		if (!invitation) return true;
		const email = await guard.userEmail(actor);
		return email !== null && email.trim().toLowerCase() === invitation.email.trim().toLowerCase();
	}

	async function route(request: Request, actor: string | null): Promise<Response | null> {
		const url = new URL(request.url);
		const { pathname } = url;
		const method = request.method.toUpperCase();

		const acceptMatch = pathname.match(/^\/auth\/org\/invite\/([^/]+)\/accept$/);
		if (method === "POST" && acceptMatch) {
			const invitationId = acceptMatch[1];
			if (!invitationId) return errorResponse("Missing invitationId", 400);
			try {
				const body = (await request.json()) as { userId?: string };
				if (actor !== null && body.userId !== undefined && body.userId !== actor)
					return forbidden();
				if (actor !== null && !(await invitedActor(invitationId, actor))) return forbidden();
				// Anyone can register an address they do not control, so the mailbox must be proven.
				if (actor !== null && !guard.config.allowUnverifiedInvitationAccept) {
					if (!(await guard.mailboxProven(actor))) {
						return errorResponse("Verify your email address before accepting", 403);
					}
				}
				const member = await acceptInvitation(invitationId, actor ?? body.userId ?? "");
				return jsonResponse(member, 201);
			} catch (err) {
				return errorResponse(err instanceof Error ? err.message : "Unknown error", 400);
			}
		}

		const revokeMatch = pathname.match(/^\/auth\/org\/invite\/([^/]+)$/);
		if (method === "DELETE" && revokeMatch) {
			const invitationId = revokeMatch[1];
			if (!invitationId) return errorResponse("Missing invitationId", 400);
			if (actor !== null) {
				const invitation = await guard.invitationOf(invitationId);
				if (!invitation) return errorResponse("Invitation not found", 404);
				const denied = await denyUnlessAllowed(invitation.orgId, actor, "members:invite");
				if (denied) return denied;
				const ranks = { getMember, getRoles, hasPermission };
				if (!(await mayGrantRole(ranks, invitation.orgId, actor, invitation.role))) {
					return forbidden();
				}
			}
			await revokeInvitation(invitationId);
			return jsonResponse({ success: true });
		}

		return handleRequest(request, actor);
	}

	async function guarded(request: Request): Promise<Response | null> {
		const { pathname } = new URL(request.url);
		if (pathname !== "/auth/org" && !pathname.startsWith("/auth/org/")) return null;
		const actor = await resolveHandlerActor(request, guard.deps, guard.config);
		if (actor.kind === "denied") return actor.response;
		// Creating, inviting, accepting and role changes outlive an impersonation session.
		const method = request.method.toUpperCase();
		const grants = method === "POST" || method === "PATCH";
		if (grants && (await guard.deps.isImpersonation?.(request))) return impersonationRefused();
		return route(request, actor.kind === "user" ? actor.userId : null);
	}

	return {
		handleRequest: guarded,
	};
}
