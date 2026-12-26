/**
 * Admin module for TheAuth.
 *
 * @example
 * ```typescript
 * const theauth = await createTheAuth({
 *   database: { provider: 'sqlite', url: 'theauth.db' },
 *   admin: { adminUserIds: ['user_abc123'], allowImpersonation: true },
 * });
 *
 * await theauth.admin.banUser('user_xyz', 'Violating terms');
 * const { session } = await theauth.admin.impersonate('user_abc123', 'user_xyz');
 * ```
 */

import { eq, sql } from "drizzle-orm";
import type { Database } from "../db/database.js";
import { agents, sessions, users } from "../db/schema.js";
import type { DatabaseHookRunner } from "../hooks/database-hooks.js";
import { createDatabaseHookRunner } from "../hooks/database-hooks.js";
import { withUserUpdate } from "../hooks/user-update-hooks.js";
import type { RevocationBus } from "../mcp/revocation-bus.js";
import { endRememberedDevices, tryEndRememberedDevices } from "../session/persistent/cascade.js";
import type { SessionManager } from "../session/session.js";
import { createGdprModule } from "./gdpr.js";
import type { RequestUserResolver } from "./request-user.js";
import {
	createRequestUserResolver,
	isImpersonationRequest,
	requestUserId,
} from "./request-user.js";
import { escapeLike } from "./scim-helpers.js";
import { SAVED_EXPIRY } from "./scim-offboarding.js";
import { revokeUserMcpAccess } from "./user-revocation.js";

export interface AdminConfig {
	/** User IDs that are global admins */
	adminUserIds?: string[];
	/** Allow impersonation (default: true) */
	allowImpersonation?: boolean;
	/** Impersonation session TTL in seconds (default: 3600 = 1 hour) */
	impersonationTtlSeconds?: number;
	/** Callback for audit logging admin actions */
	onAdminAction?: (entry: AdminAuditEntry) => void | Promise<void>;
}

export interface AdminAuditEntry {
	adminUserId: string;
	action: string;
	targetUserId: string;
	details?: Record<string, unknown>;
	timestamp: Date;
}

export interface AdminUser {
	id: string;
	email: string;
	name: string | null;
	banned: boolean;
	banReason?: string;
	banExpiresAt?: Date;
	agentCount: number;
	createdAt: Date;
}

export interface AdminModule {
	isAdmin: (userId: string) => Promise<boolean>;
	listUsers: (options?: {
		limit?: number;
		offset?: number;
		search?: string;
	}) => Promise<{ users: AdminUser[]; total: number }>;
	getUser: (userId: string) => Promise<AdminUser | null>;
	banUser: (userId: string, reason?: string, expiresAt?: Date) => Promise<void>;
	unbanUser: (userId: string) => Promise<void>;
	deleteUser: (userId: string) => Promise<void>;
	impersonate: (
		adminUserId: string,
		targetUserId: string,
	) => Promise<{ session: { token: string; expiresAt: Date }; impersonating: boolean }>;
	stopImpersonation: (sessionToken: string) => Promise<void>;
	forcePasswordReset: (userId: string) => Promise<void>;
	handleRequest: (request: Request) => Promise<Response | null>;
}

// Internal row type (matches schema with ban columns)

type UserRow = typeof users.$inferSelect;

const DEFAULT_IMPERSONATION_TTL_SECONDS = 3600; // 1 hour

export function createAdminModule(
	config: AdminConfig,
	db: Database,
	sessionManager: SessionManager | null,
	revocations?: RevocationBus | null,
	databaseHooks: DatabaseHookRunner = createDatabaseHookRunner(undefined),
	resolveUser?: RequestUserResolver,
): AdminModule {
	const adminUserIds = new Set(config.adminUserIds ?? []);
	const allowImpersonation = config.allowImpersonation ?? true;
	const impersonationTtlSeconds =
		config.impersonationTtlSeconds ?? DEFAULT_IMPERSONATION_TTL_SECONDS;
	const onAdminAction = config.onAdminAction;

	async function logAdminAction(
		adminUserId: string,
		action: string,
		targetUserId: string,
		details?: Record<string, unknown>,
	): Promise<void> {
		if (onAdminAction) {
			try {
				await onAdminAction({
					adminUserId,
					action,
					targetUserId,
					details,
					timestamp: new Date(),
				});
			} catch {
				// Audit logging should never break the admin action
			}
		}
	}

	async function isAdmin(userId: string): Promise<boolean> {
		return adminUserIds.has(userId);
	}

	async function getAgentCountForUser(userId: string): Promise<number> {
		const rows = await db
			.select({ count: sql<number>`count(*)`.mapWith(Number) })
			.from(agents)
			.where(eq(agents.ownerId, userId));
		return Number(rows[0]?.count ?? 0);
	}

	function rowToAdminUser(row: UserRow, agentCount: number): AdminUser {
		const banned = (row.banned ?? 0) === 1;
		return {
			id: row.id,
			email: row.email,
			name: row.name,
			banned,
			banReason: banned && row.banReason ? row.banReason : undefined,
			banExpiresAt: banned && row.banExpiresAt ? row.banExpiresAt : undefined,
			agentCount,
			createdAt: row.createdAt,
		};
	}

	async function listUsers(options?: {
		limit?: number;
		offset?: number;
		search?: string;
	}): Promise<{ users: AdminUser[]; total: number }> {
		const limit = options?.limit ?? 50;
		const offset = options?.offset ?? 0;
		const search = options?.search;

		let rows: UserRow[];
		let countRows: { count: number }[];

		if (search) {
			const pattern = `%${escapeLike(search.toLowerCase())}%`;
			const emailMatches = (p: string) => sql`lower(${users.email}) LIKE ${p} ESCAPE '!'`;
			rows = await db.select().from(users).where(emailMatches(pattern)).limit(limit).offset(offset);
			countRows = await db
				.select({ count: sql<number>`count(*)`.mapWith(Number) })
				.from(users)
				.where(emailMatches(pattern));
		} else {
			rows = await db.select().from(users).limit(limit).offset(offset);
			countRows = await db.select({ count: sql<number>`count(*)`.mapWith(Number) }).from(users);
		}

		const total = Number(countRows[0]?.count ?? 0);

		const adminUsers = await Promise.all(
			rows.map(async (row) => {
				const agentCount = await getAgentCountForUser(row.id);
				return rowToAdminUser(row, agentCount);
			}),
		);

		return { users: adminUsers, total };
	}

	async function getUser(userId: string): Promise<AdminUser | null> {
		const rows = await db.select().from(users).where(eq(users.id, userId));
		const row = rows[0];
		if (!row) return null;
		const agentCount = await getAgentCountForUser(userId);
		return rowToAdminUser(row, agentCount);
	}

	async function banUser(userId: string, reason?: string, expiresAt?: Date): Promise<void> {
		const [row] = await db
			.select({ metadata: users.metadata })
			.from(users)
			.where(eq(users.id, userId));
		// A new ban replaces any expiry SCIM was holding for the old one.
		const { [SAVED_EXPIRY]: held, ...metadata } = row?.metadata ?? {};
		const reset = held === undefined ? {} : { metadata };
		await withUserUpdate(databaseHooks, db, userId, reset, async (hooked) => {
			await db
				.update(users)
				.set({
					...hooked,
					banned: 1,
					banReason: reason ?? null,
					banExpiresAt: expiresAt ?? null,
					updatedAt: new Date(),
				})
				.where(eq(users.id, userId));
		});

		// Revoke all active sessions for the banned user
		await db.delete(sessions).where(eq(sessions.userId, userId));
		await tryEndRememberedDevices(db, userId, "account_disabled");

		// Revoke the user's agents and push `sub` and `agent` rows so MCP access and refresh
		// tokens die everywhere. The `sub` row is a watermark: unban does not bring old tokens back,
		// and revoked agents stay revoked (re-create or re-activate them on purpose).
		await revokeUserMcpAccess(db, revocations, userId, "admin.banUser");

		await logAdminAction("system", "ban_user", userId, {
			reason,
			expiresAt: expiresAt?.toISOString(),
		});
	}

	async function unbanUser(userId: string): Promise<void> {
		// Throws on purpose: a device the ban failed to end must not come back with the unban.
		await endRememberedDevices(db, userId, "account_disabled", { keepSessions: true });
		const [row] = await db
			.select({ metadata: users.metadata })
			.from(users)
			.where(eq(users.id, userId));
		// A SCIM deactivation flag left behind would keep keys and OIDC off after the unban.
		const { "scim:active": scimActive, [SAVED_EXPIRY]: held, ...metadata } = row?.metadata ?? {};
		const reset = scimActive === undefined && held === undefined ? {} : { metadata };
		await withUserUpdate(databaseHooks, db, userId, reset, async (hooked) => {
			await db
				.update(users)
				.set({
					...hooked,
					banned: 0,
					banReason: null,
					banExpiresAt: null,
					updatedAt: new Date(),
				})
				.where(eq(users.id, userId));
		});

		await logAdminAction("system", "unban_user", userId);
	}

	async function deleteUser(userId: string): Promise<void> {
		// Agents are revoked first (with their delegation links and the MCP revocation rows), then
		// owned rows move to a tombstone user so the foreign keys hold when the user row goes.
		// Audit logs are kept, with the user's ids replaced.
		await createGdprModule(db, revocations).deleteUser(userId, {
			keepAuditLogs: true,
			revocationReason: "admin.deleteUser",
		});

		await logAdminAction("system", "delete_user", userId);
	}

	async function impersonate(
		adminUserId: string,
		targetUserId: string,
	): Promise<{ session: { token: string; expiresAt: Date }; impersonating: boolean }> {
		if (!allowImpersonation) throw new Error("Impersonation is disabled");
		if (!sessionManager) throw new Error("Session manager is required for impersonation");

		const isAdminUser = await isAdmin(adminUserId);
		if (!isAdminUser) throw new Error(`User "${adminUserId}" is not an admin`);

		// Impersonation sessions use a shorter TTL (default: 1 hour)
		const impersonationExpiresAt = new Date(Date.now() + impersonationTtlSeconds * 1000);

		const { token, session } = await sessionManager.create(
			targetUserId,
			{
				impersonating: true,
				adminUserId,
				impersonationExpiresAt: impersonationExpiresAt.toISOString(),
				sessionType: "impersonation",
			},
			{ notAfter: impersonationExpiresAt },
		);

		await logAdminAction(adminUserId, "impersonate", targetUserId);

		return {
			session: { token, expiresAt: session.expiresAt },
			impersonating: true,
		};
	}

	async function stopImpersonation(sessionToken: string): Promise<void> {
		if (!sessionManager) throw new Error("Session manager is required");
		const session = await sessionManager.validate(sessionToken);
		if (!session) throw new Error("Invalid or expired session token");
		await sessionManager.revoke(session.id);
	}

	async function forcePasswordReset(userId: string): Promise<void> {
		await withUserUpdate(databaseHooks, db, userId, {}, async (hooked) => {
			await db
				.update(users)
				.set({ ...hooked, forcePasswordReset: 1, updatedAt: new Date() })
				.where(eq(users.id, userId));
		});
		await tryEndRememberedDevices(db, userId, "password_change_required", { keepSessions: true });

		await logAdminAction("system", "force_password_reset", userId);
	}

	/** Every route but stop-impersonation, which proves itself with the token it ends. */
	const ADMIN_ROUTE = /^\/auth\/admin\/(users(\/[^/]+(\/(ban|unban))?)?|impersonate\/[^/]+)$/;
	const actingUser = resolveUser ?? createRequestUserResolver(db, sessionManager, null);

	async function handleRequest(request: Request): Promise<Response | null> {
		const url = new URL(request.url);
		const { pathname } = url;
		const { method } = request;

		const json = (data: unknown, status = 200) =>
			new Response(JSON.stringify(data), {
				status,
				headers: { "Content-Type": "application/json" },
			});

		// The acting admin is the signed-in user, never an id from the request.
		let actorId = "";
		if (ADMIN_ROUTE.test(pathname)) {
			if (await isImpersonationRequest(request, sessionManager)) {
				return json({ error: "Admin access required" }, 403);
			}
			const userId = await requestUserId(request, actingUser);
			if (!userId) return json({ error: "Authentication required" }, 401);
			if (!(await isAdmin(userId))) return json({ error: "Admin access required" }, 403);
			actorId = userId;
		}

		if (method === "GET" && pathname === "/auth/admin/users") {
			const limit = url.searchParams.get("limit")
				? Number(url.searchParams.get("limit"))
				: undefined;
			const offset = url.searchParams.get("offset")
				? Number(url.searchParams.get("offset"))
				: undefined;
			const search = url.searchParams.get("search") ?? undefined;
			const result = await listUsers({ limit, offset, search });
			return json(result);
		}

		const userMatch = /^\/auth\/admin\/users\/([^/]+)$/.exec(pathname);
		if (method === "GET" && userMatch) {
			const userId = decodeURIComponent(userMatch[1] ?? "");
			const user = await getUser(userId);
			if (!user) return json({ error: "User not found" }, 404);
			return json(user);
		}

		const banMatch = /^\/auth\/admin\/users\/([^/]+)\/ban$/.exec(pathname);
		if (method === "POST" && banMatch) {
			const userId = decodeURIComponent(banMatch[1] ?? "");
			let body: Record<string, unknown> = {};
			try {
				body = (await request.json()) as Record<string, unknown>;
			} catch {}
			const reason = typeof body.reason === "string" ? body.reason : undefined;
			const expiresAt = body.expiresAt ? new Date(body.expiresAt as string) : undefined;
			await banUser(userId, reason, expiresAt);
			return json({ success: true });
		}

		const unbanMatch = /^\/auth\/admin\/users\/([^/]+)\/unban$/.exec(pathname);
		if (method === "POST" && unbanMatch) {
			const userId = decodeURIComponent(unbanMatch[1] ?? "");
			await unbanUser(userId);
			return json({ success: true });
		}

		const deleteMatch = /^\/auth\/admin\/users\/([^/]+)$/.exec(pathname);
		if (method === "DELETE" && deleteMatch) {
			const userId = decodeURIComponent(deleteMatch[1] ?? "");
			await deleteUser(userId);
			return json({ success: true });
		}

		const impersonateMatch = /^\/auth\/admin\/impersonate\/([^/]+)$/.exec(pathname);
		if (method === "POST" && impersonateMatch) {
			const targetUserId = decodeURIComponent(impersonateMatch[1] ?? "");
			try {
				const result = await impersonate(actorId, targetUserId);
				return json(result);
			} catch (err) {
				return json({ error: err instanceof Error ? err.message : "Unknown error" }, 403);
			}
		}

		if (method === "POST" && pathname === "/auth/admin/stop-impersonation") {
			const auth = request.headers.get("Authorization");
			const token = auth?.startsWith("Bearer ") ? auth.slice(7) : null;
			if (!token) return json({ error: "Missing Authorization header" }, 401);
			try {
				await stopImpersonation(token);
				return json({ success: true });
			} catch (err) {
				return json({ error: err instanceof Error ? err.message : "Unknown error" }, 400);
			}
		}

		return null;
	}

	return {
		isAdmin,
		listUsers,
		getUser,
		banUser,
		unbanUser,
		deleteUser,
		impersonate,
		stopImpersonation,
		forcePasswordReset,
		handleRequest,
	};
}
