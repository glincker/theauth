import { and, eq, inArray, sql } from "drizzle-orm";
import { ensureTombstoneUser } from "../audit/erasure.js";
import { organizations, orgMembers, users } from "../db/schema.js";
import { createDrizzleKernel } from "../db/store/drizzle-kernel.js";
import type { Where, WriteOp } from "../db/store/types.js";
import type { FilterAst } from "./scim-filter.js";
import { evaluateFilter, ScimFilterError } from "./scim-filter.js";
import type { GroupPatch } from "./scim-group-patch.js";
import { applyGroupPatch, memberValues } from "./scim-group-patch.js";
import type { FilterClause } from "./scim-helpers.js";
import {
	buildGroupSqlConditions,
	generateId,
	getBaseUrl,
	orgRowToScim,
	parseScimFilter,
	parseSortSpec,
	SCHEMA_LIST,
	SCHEMA_PATCH,
	scimError,
	scimResponse,
	sortResources,
} from "./scim-helpers.js";
import { SCIM_GROUP_OWNER_ID } from "./scim-offboarding.js";
import { ScimPatchError } from "./scim-patch.js";
import type { OrgMemberRow, OrgRow, PatchBody, ScimHandlerContext } from "./scim-types.js";

export function createScimGroupHandlers(ctx: ScimHandlerContext) {
	const { db, writeScimAudit } = ctx;

	async function getMembersForOrg(orgId: string): Promise<OrgMemberRow[]> {
		return (await db
			.select()
			.from(orgMembers)
			.where(eq(orgMembers.orgId, orgId))) as OrgMemberRow[];
	}

	async function getMemberEmails(memberRows: OrgMemberRow[]): Promise<Map<string, string>> {
		if (memberRows.length === 0) return new Map();
		const ids = memberRows.map((m) => m.userId);
		const emailRows = (await db
			.select({ id: users.id, email: users.email })
			.from(users)
			.where(inArray(users.id, ids))) as { id: string; email: string }[];
		return new Map(emailRows.map((r) => [r.id, r.email]));
	}

	/**
	 * Writes only the rows that change, so a member who stays is never absent and keeps the row id
	 * and role. Returns a 409 instead of writing when the change would leave no owner row.
	 */
	async function changeMembers(
		org: OrgRow,
		change: (present: Set<string>) => { add: Iterable<string>; remove: Set<string> },
		now: Date,
	): Promise<Response | null> {
		const current = await getMembersForOrg(org.id);
		const present = new Set(current.map((r) => r.userId));
		const { add, remove } = change(present);
		const stale = current.filter((r) => remove.has(r.userId));
		if (stale.some((r) => r.role === "owner" || r.userId === org.ownerId)) {
			const owners = current.filter((r) => r.role === "owner");
			const staying = owners.filter((r) => !remove.has(r.userId));
			if (owners.length > 0 && staying.length === 0) {
				return scimError("Cannot remove the last owner of the group", 409, "mutability");
			}
			const next = staying[0];
			if (next && remove.has(org.ownerId)) {
				await db
					.update(organizations)
					.set({ ownerId: next.userId })
					.where(eq(organizations.id, org.id));
			}
		}
		// A group created before the placeholder may store an owner who is leaving or already gone.
		const ownerStays =
			current.some((r) => r.role === "owner" && !remove.has(r.userId)) ||
			(present.has(org.ownerId) && !remove.has(org.ownerId));
		if (
			!ownerStays &&
			org.metadata?.["scim:provisioned"] === true &&
			org.ownerId !== SCIM_GROUP_OWNER_ID
		) {
			await ensureTombstoneUser(db, SCIM_GROUP_OWNER_ID, { "theauth:system": true });
			await db
				.update(organizations)
				.set({ ownerId: SCIM_GROUP_OWNER_ID })
				.where(eq(organizations.id, org.id));
		}
		if (stale.length > 0) {
			await db.delete(orgMembers).where(
				inArray(
					orgMembers.id,
					stale.map((r) => r.id),
				),
			);
		}
		const added = [...add].filter((userId) => !present.has(userId));
		if (added.length > 0) {
			await db.insert(orgMembers).values(
				added.map((userId) => ({
					id: `om_scim_${generateId()}`,
					orgId: org.id,
					userId,
					role: "member",
					joinedAt: now,
				})),
			);
		}
		return null;
	}

	const replaceWith = (wanted: Set<string>) => (present: Set<string>) => ({
		add: wanted,
		remove: new Set([...present].filter((userId) => !wanted.has(userId))),
	});

	async function hasUnknownUser(ids: string[]): Promise<boolean> {
		if (ids.length === 0) return false;
		const known = await db.select({ id: users.id }).from(users).where(inArray(users.id, ids));
		return known.length !== ids.length;
	}

	function readMembers(value: unknown): Set<string> | Response {
		try {
			return new Set(memberValues(value));
		} catch (err) {
			if (err instanceof ScimPatchError) return scimError(err.message, err.status, err.scimType);
			throw err;
		}
	}

	async function handleListGroups(request: Request): Promise<Response> {
		const url = new URL(request.url);
		const filterParam = url.searchParams.get("filter") ?? "";
		const startIndex = Math.max(1, parseInt(url.searchParams.get("startIndex") ?? "1", 10));
		const count = Math.min(200, parseInt(url.searchParams.get("count") ?? "100", 10));
		const baseUrl = getBaseUrl(request);
		const sortSpec = parseSortSpec(url);

		let ast: FilterAst | null = null;
		let clauses: FilterClause[] | null = null;
		if (filterParam) {
			try {
				const parsed = parseScimFilter(filterParam);
				ast = parsed.ast;
				clauses = parsed.clauses;
			} catch (err) {
				if (err instanceof ScimFilterError) {
					return scimError(err.message, 400, "invalidFilter");
				}
				throw err;
			}
		}

		const conditions = clauses ? buildGroupSqlConditions(clauses) : null;
		const whereClause = conditions && conditions.length > 0 ? and(...conditions) : undefined;

		if (conditions !== null && !sortSpec) {
			const countRows = await db
				.select({ count: sql<number>`count(*)`.mapWith(Number) })
				.from(organizations)
				.where(whereClause);
			const totalResults = Number(countRows[0]?.count ?? 0);

			const offset = startIndex - 1;
			const orgRows = (await db
				.select()
				.from(organizations)
				.where(whereClause)
				.limit(count)
				.offset(offset)) as OrgRow[];

			const resources = await Promise.all(
				orgRows.map(async (org) => {
					const members = await getMembersForOrg(org.id);
					const memberEmails = await getMemberEmails(members);
					return orgRowToScim(org, members, memberEmails, baseUrl);
				}),
			);

			return scimResponse({
				schemas: [SCHEMA_LIST],
				totalResults,
				startIndex,
				itemsPerPage: orgRows.length,
				Resources: resources,
			});
		}

		const allOrgs = (await db.select().from(organizations)) as OrgRow[];
		const resources = await Promise.all(
			allOrgs.map(async (org) => {
				const members = await getMembersForOrg(org.id);
				const memberEmails = await getMemberEmails(members);
				return { org, scim: orgRowToScim(org, members, memberEmails, baseUrl) };
			}),
		);
		const matched = ast
			? resources.filter(({ scim }) => evaluateFilter(ast as FilterAst, scim))
			: resources;
		const sorted = sortSpec ? sortResources(matched, sortSpec) : matched;
		const totalResults = sorted.length;
		const page = sorted.slice(startIndex - 1, startIndex - 1 + count);

		return scimResponse({
			schemas: [SCHEMA_LIST],
			totalResults,
			startIndex,
			itemsPerPage: page.length,
			Resources: page.map((p) => p.scim),
		});
	}
	async function handleGetGroup(request: Request, groupId: string): Promise<Response> {
		const baseUrl = getBaseUrl(request);
		const orgRows = (await db
			.select()
			.from(organizations)
			.where(eq(organizations.id, groupId))
			.limit(1)) as OrgRow[];
		const orgRow = orgRows[0];
		if (!orgRow) return scimError("Group not found", 404, "noTarget");

		const members = await getMembersForOrg(groupId);
		const memberEmails = await getMemberEmails(members);
		return scimResponse(orgRowToScim(orgRow, members, memberEmails, baseUrl));
	}

	async function handleCreateGroup(request: Request): Promise<Response> {
		const auditStart = performance.now();
		let body: Record<string, unknown>;
		try {
			body = (await request.json()) as Record<string, unknown>;
		} catch {
			return scimError("Invalid JSON body", 400, "invalidValue");
		}

		const displayName = body.displayName as string | undefined;
		if (!displayName) {
			return scimError("displayName is required", 400, "invalidValue");
		}

		const externalId = (body.externalId as string | undefined) ?? null;

		const slug = displayName
			.toLowerCase()
			.replace(/[^a-z0-9]+/g, "-")
			.replace(/^-|-$/g, "")
			.slice(0, 50);

		const existingSlug = (await db
			.select({ id: organizations.id })
			.from(organizations)
			.where(eq(organizations.slug, slug))
			.limit(1)) as { id: string }[];

		const finalSlug = existingSlug.length > 0 ? `${slug}-${generateId().slice(0, 8)}` : slug;

		const id = `org_scim_${generateId()}`;
		const now = new Date();

		// ownerId is NOT NULL. A placeholder holds it, so no member or bystander gains ownership.
		const ownerId = SCIM_GROUP_OWNER_ID;
		await ensureTombstoneUser(db, ownerId, { "theauth:system": true });
		const metadata: Record<string, unknown> = { "scim:provisioned": true };
		if (externalId) metadata["scim:externalId"] = externalId;

		// An unknown member id is a client error. The batch below is still all or nothing, so a user
		// deleted between this check and the write cannot leave an org without its members.
		const parsed = readMembers(body.members ?? []);
		if (parsed instanceof Response) return parsed;
		const memberIds = [...parsed];
		if (await hasUnknownUser(memberIds)) {
			return scimError("members contains an unknown user", 400, "invalidValue");
		}

		await createDrizzleKernel(db).batch([
			{
				op: "insert",
				model: "organizations",
				row: {
					id,
					name: displayName,
					slug: finalSlug,
					ownerId,
					metadata,
					createdAt: now,
					updatedAt: now,
				},
			},
			...memberIds.map(
				(userId): WriteOp => ({
					op: "insert",
					model: "orgMembers",
					row: { id: `om_scim_${generateId()}`, orgId: id, userId, role: "member", joinedAt: now },
				}),
			),
		]);

		const orgRows = (await db
			.select()
			.from(organizations)
			.where(eq(organizations.id, id))
			.limit(1)) as OrgRow[];
		const createdMembers = await getMembersForOrg(id);
		const memberEmails = await getMemberEmails(createdMembers);
		const baseUrl = getBaseUrl(request);
		await writeScimAudit(
			"scim.group.create",
			`scim:groups:${id}`,
			ownerId,
			Math.round(performance.now() - auditStart),
		);
		return scimResponse(
			orgRowToScim(orgRows[0] as OrgRow, createdMembers, memberEmails, baseUrl),
			201,
		);
	}

	async function handleReplaceGroup(request: Request, groupId: string): Promise<Response> {
		const auditStart = performance.now();
		const orgRows = (await db
			.select()
			.from(organizations)
			.where(eq(organizations.id, groupId))
			.limit(1)) as OrgRow[];
		const existingOrg = orgRows[0];
		if (!existingOrg) return scimError("Group not found", 404, "noTarget");

		let body: Record<string, unknown>;
		try {
			body = (await request.json()) as Record<string, unknown>;
		} catch {
			return scimError("Invalid JSON body", 400, "invalidValue");
		}

		const displayName = (body.displayName as string | undefined) ?? existingOrg.name;
		const externalId = (body.externalId as string | undefined) ?? null;
		const wanted = body.members === undefined ? undefined : readMembers(body.members);
		if (wanted instanceof Response) return wanted;
		if (wanted && (await hasUnknownUser([...wanted]))) {
			return scimError("members contains an unknown user", 400, "invalidValue");
		}

		const existingMeta = existingOrg.metadata ?? {};
		const metadata: Record<string, unknown> = { ...existingMeta };
		if (externalId) metadata["scim:externalId"] = externalId;
		else metadata["scim:externalId"] = undefined;

		const now = new Date();
		if (wanted) {
			const refused = await changeMembers(existingOrg, replaceWith(wanted), now);
			if (refused) return refused;
		}
		await db
			.update(organizations)
			.set({ name: displayName, metadata, updatedAt: now })
			.where(eq(organizations.id, groupId));

		const updatedOrg = (await db
			.select()
			.from(organizations)
			.where(eq(organizations.id, groupId))
			.limit(1)) as OrgRow[];
		const members = await getMembersForOrg(groupId);
		const memberEmails = await getMemberEmails(members);
		const baseUrl = getBaseUrl(request);
		await writeScimAudit(
			"scim.group.replace",
			`scim:groups:${groupId}`,
			(updatedOrg[0] as OrgRow).ownerId,
			Math.round(performance.now() - auditStart),
		);
		return scimResponse(orgRowToScim(updatedOrg[0] as OrgRow, members, memberEmails, baseUrl));
	}

	async function handlePatchGroup(request: Request, groupId: string): Promise<Response> {
		const auditStart = performance.now();
		const orgRows = (await db
			.select()
			.from(organizations)
			.where(eq(organizations.id, groupId))
			.limit(1)) as OrgRow[];
		const current = orgRows[0];
		if (!current) return scimError("Group not found", 404, "noTarget");

		let body: PatchBody;
		try {
			body = (await request.json()) as PatchBody;
		} catch {
			return scimError("Invalid JSON body", 400, "invalidValue");
		}

		if (
			!body.schemas?.includes(SCHEMA_PATCH) ||
			!Array.isArray(body.Operations) ||
			body.Operations.length === 0
		) {
			return scimError("Invalid PATCH body: missing Operations", 400, "invalidValue");
		}

		const before = new Set((await getMembersForOrg(groupId)).map((m) => m.userId));
		let patched: GroupPatch;
		try {
			patched = applyGroupPatch(
				groupId,
				{ displayName: current.name, members: new Set(before) },
				body.Operations,
			);
		} catch (err) {
			if (err instanceof ScimPatchError) {
				return scimError(err.message, err.status, err.scimType);
			}
			throw err;
		}

		const added = [...patched.members].filter((userId) => !before.has(userId));
		if (await hasUnknownUser(added)) {
			return scimError("members contains an unknown user", 400, "invalidValue");
		}

		const { displayName } = patched;
		const updatedMeta: Record<string, unknown> = { ...(current.metadata ?? {}) };
		if (patched.externalId !== undefined) updatedMeta["scim:externalId"] = patched.externalId;
		const now = new Date();
		if (patched.membersTouched) {
			const removed = new Set([...before].filter((userId) => !patched.members.has(userId)));
			const refused = await changeMembers(
				current,
				patched.membersReplaced
					? replaceWith(patched.members)
					: () => ({ add: added, remove: removed }),
				now,
			);
			if (refused) return refused;
		}

		await db
			.update(organizations)
			.set({ name: displayName, metadata: updatedMeta, updatedAt: now })
			.where(eq(organizations.id, groupId));

		const updatedOrg = (await db
			.select()
			.from(organizations)
			.where(eq(organizations.id, groupId))
			.limit(1)) as OrgRow[];
		const members = await getMembersForOrg(groupId);
		const memberEmails = await getMemberEmails(members);
		const baseUrl = getBaseUrl(request);
		await writeScimAudit(
			"scim.group.update",
			`scim:groups:${groupId}`,
			(updatedOrg[0] as OrgRow).ownerId,
			Math.round(performance.now() - auditStart),
		);
		return scimResponse(orgRowToScim(updatedOrg[0] as OrgRow, members, memberEmails, baseUrl));
	}

	async function handleDeleteGroup(_request: Request, groupId: string): Promise<Response> {
		const auditStart = performance.now();
		const orgRows = (await db
			.select()
			.from(organizations)
			.where(eq(organizations.id, groupId))
			.limit(1)) as OrgRow[];
		const existing = orgRows[0];
		if (!existing) return scimError("Group not found", 404, "noTarget");

		// Children first, all in one atomic group. Handles without foreign keys do not cascade.
		const byOrg: Where[] = [{ field: "orgId", op: "eq", value: groupId }];
		await createDrizzleKernel(db).batch([
			{ op: "delete", model: "orgMembers", where: byOrg },
			{ op: "delete", model: "orgInvitations", where: byOrg },
			{ op: "delete", model: "orgRoles", where: byOrg },
			{ op: "delete", model: "organizations", where: [{ field: "id", op: "eq", value: groupId }] },
		]);

		await writeScimAudit(
			"scim.group.delete",
			`scim:groups:${groupId}`,
			existing.ownerId,
			Math.round(performance.now() - auditStart),
		);
		return new Response(null, { status: 204 });
	}

	return {
		handleListGroups,
		handleGetGroup,
		handleCreateGroup,
		handleReplaceGroup,
		handlePatchGroup,
		handleDeleteGroup,
	};
}
