/**
 * API key management for TheAuth.
 * Keys are stored as SHA-256 hashes, the full key is returned once at creation and never stored.
 *
 * @example
 * ```typescript
 * const theauth = await createTheAuth({
 *   database: { provider: 'sqlite', url: 'theauth.db' },
 *   apiKeys: { prefix: 'kos_', defaultExpiryDays: 90 },
 * });
 *
 * const { key, apiKey } = await theauth.apiKeys.create({
 *   userId: 'user_abc',
 *   name: 'CI token',
 *   permissions: ['agents:read'],
 * });
 * // key = 'kos_a3f8c2e1...', show once, store nowhere
 * ```
 */

import { eq } from "drizzle-orm";
import { generateId, randomBytesHex, sha256 } from "../crypto/web-crypto.js";
import type { Database } from "../db/database.js";
import { apiKeys as apiKeysTable } from "../db/schema.js";
import type { ApiKeyScopeConfig } from "./api-key-scope.js";
import { checkKeyPermissions, parsePermissionList } from "./api-key-scope.js";
import type { HandlerGuardConfig } from "./handler-guard.js";
import { forbidden, resolveHandlerActor } from "./handler-guard.js";
import type { ModuleRequestDeps } from "./request-user.js";
import { impersonationRefused } from "./request-user.js";
import { isUserAccessEnded } from "./user-revocation.js";

export interface ApiKeyManagerConfig extends HandlerGuardConfig, ApiKeyScopeConfig {
	/** Prefix for API keys (default: "kos_") */
	prefix?: string;
	/** Default expiry in days (default: 365) */
	defaultExpiryDays?: number;
}

export interface ApiKey {
	id: string;
	userId: string;
	name: string;
	prefix: string;
	permissions: string[];
	expiresAt: Date | null;
	lastUsedAt: Date | null;
	createdAt: Date;
}

export interface ApiKeyManagerModule {
	create: (input: {
		userId: string;
		name: string;
		permissions: string[];
		expiresAt?: Date;
	}) => Promise<{ apiKey: ApiKey; key: string }>;
	validate: (
		key: string,
	) => Promise<{ userId: string; permissions: string[]; keyId: string } | null>;
	/** Validate a key and check that it has the required permission */
	validateWithScope: (
		key: string,
		requiredPermission: string,
	) => Promise<{ userId: string; permissions: string[]; keyId: string } | null>;
	list: (userId: string) => Promise<ApiKey[]>;
	revoke: (keyId: string) => Promise<void>;
	rotate: (keyId: string) => Promise<{ apiKey: ApiKey; key: string }>;
	handleRequest: (request: Request) => Promise<Response | null>;
}

async function hashKey(key: string): Promise<string> {
	return sha256(key);
}

interface ApiKeyRow {
	id: string;
	userId: string;
	name: string;
	keyHash: string;
	keyPrefix: string;
	permissions: string[];
	expiresAt: Date | null;
	lastUsedAt: Date | null;
	createdAt: Date;
}

function rowToApiKey(row: ApiKeyRow): ApiKey {
	return {
		id: row.id,
		userId: row.userId,
		name: row.name,
		prefix: row.keyPrefix,
		permissions: row.permissions,
		expiresAt: row.expiresAt,
		lastUsedAt: row.lastUsedAt,
		createdAt: row.createdAt,
	};
}

/** Undefined when absent (the default expiry applies), null when it is not a date. */
export function parseKeyExpiry(value: unknown): Date | null | undefined {
	if (value === undefined || value === null || value === "") return undefined;
	if (typeof value !== "string" && typeof value !== "number") return null;
	const date = new Date(value);
	return Number.isNaN(date.getTime()) ? null : date;
}

export function createApiKeyManagerModule(
	config: ApiKeyManagerConfig,
	db: Database,
	deps: ModuleRequestDeps = {},
): ApiKeyManagerModule {
	const prefix = config.prefix ?? "kos_";
	const defaultExpiryDays = config.defaultExpiryDays ?? 365;

	function generateKey(): string {
		return `${prefix}${randomBytesHex(32)}`;
	}

	function computeDefaultExpiry(): Date {
		const d = new Date();
		d.setDate(d.getDate() + defaultExpiryDays);
		return d;
	}

	async function create(input: {
		userId: string;
		name: string;
		permissions: string[];
		expiresAt?: Date;
	}): Promise<{ apiKey: ApiKey; key: string }> {
		const key = generateKey();
		const keyHash = await hashKey(key);
		const keyPrefix = key.slice(0, prefix.length + 8); // prefix + first 8 hex chars
		const id = `key_${generateId().replace(/-/g, "")}`;
		const now = new Date();
		const expiresAt = input.expiresAt ?? computeDefaultExpiry();
		// An invalid date stores as null, which means the key never expires.
		if (Number.isNaN(expiresAt.getTime())) throw new Error("Invalid expiresAt");

		await db.insert(apiKeysTable).values({
			id,
			userId: input.userId,
			name: input.name,
			keyHash,
			keyPrefix,
			permissions: input.permissions,
			expiresAt,
			lastUsedAt: null,
			createdAt: now,
		});

		const apiKey: ApiKey = {
			id,
			userId: input.userId,
			name: input.name,
			prefix: keyPrefix,
			permissions: input.permissions,
			expiresAt,
			lastUsedAt: null,
			createdAt: now,
		};

		return { apiKey, key };
	}

	async function validate(
		key: string,
	): Promise<{ userId: string; permissions: string[]; keyId: string } | null> {
		const keyHash = await hashKey(key);
		const now = new Date();

		const rows = await db.select().from(apiKeysTable).where(eq(apiKeysTable.keyHash, keyHash));

		const row = rows[0] as ApiKeyRow | undefined;
		if (!row) return null;

		// Check expiry (null expiresAt = never expires)
		if (row.expiresAt !== null && row.expiresAt <= now) return null;

		// A banned or deactivated owner's keys stop working, and work again after an unban.
		if (await isUserAccessEnded(db, row.userId)) return null;

		// Update lastUsedAt (awaited to guarantee tracking)
		await db.update(apiKeysTable).set({ lastUsedAt: now }).where(eq(apiKeysTable.id, row.id));

		return {
			userId: row.userId,
			permissions: row.permissions,
			keyId: row.id,
		};
	}

	async function validateWithScope(
		key: string,
		requiredPermission: string,
	): Promise<{ userId: string; permissions: string[]; keyId: string } | null> {
		const result = await validate(key);
		if (!result) return null;

		// Wildcard permission grants access to everything
		if (result.permissions.includes("*")) return result;

		// Check the specific permission
		if (!result.permissions.includes(requiredPermission)) return null;

		return result;
	}

	async function list(userId: string): Promise<ApiKey[]> {
		const rows = (await db
			.select()
			.from(apiKeysTable)
			.where(eq(apiKeysTable.userId, userId))) as ApiKeyRow[];
		return rows.map(rowToApiKey);
	}

	async function revoke(keyId: string): Promise<void> {
		await db.delete(apiKeysTable).where(eq(apiKeysTable.id, keyId));
	}

	async function rotate(keyId: string): Promise<{ apiKey: ApiKey; key: string }> {
		const rows = (await db
			.select()
			.from(apiKeysTable)
			.where(eq(apiKeysTable.id, keyId))) as ApiKeyRow[];
		const existing = rows[0];
		if (!existing) throw new Error(`API key "${keyId}" not found`);

		await revoke(keyId);

		// Create a new key with the same config
		return create({
			userId: existing.userId,
			name: existing.name,
			permissions: existing.permissions,
			expiresAt: existing.expiresAt ?? undefined,
		});
	}

	async function handleRequest(request: Request): Promise<Response | null> {
		const { pathname } = new URL(request.url);
		if (pathname !== "/auth/api-keys" && !pathname.startsWith("/auth/api-keys/")) return null;
		const actor = await resolveHandlerActor(request, deps, config);
		if (actor.kind === "denied") return actor.response;
		if (request.method === "POST" && (await deps.isImpersonation?.(request))) {
			return impersonationRefused();
		}
		return route(request, actor.kind === "user" ? actor.userId : null);
	}

	/** `actorId` is the authenticated user, or null for trusted server use. A user only touches their own keys. */
	async function route(request: Request, actorId: string | null): Promise<Response | null> {
		const url = new URL(request.url);
		const { pathname } = url;
		const { method } = request;
		const ownsKey = async (keyId: string): Promise<boolean> => {
			if (actorId === null) return true;
			const mine = await list(actorId);
			return mine.some((k) => k.id === keyId);
		};

		const json = (data: unknown, status = 200) =>
			new Response(JSON.stringify(data), {
				status,
				headers: { "Content-Type": "application/json" },
			});

		if (method === "POST" && pathname === "/auth/api-keys") {
			let body: unknown;
			try {
				body = await request.json();
			} catch {
				return json({ error: "Invalid JSON body" }, 400);
			}
			const b = body as Record<string, unknown>;
			const permissions = parsePermissionList(b.permissions);
			if (typeof b.userId !== "string" || typeof b.name !== "string" || !permissions) {
				return json({ error: "Missing required fields: userId, name, permissions" }, 400);
			}
			if (actorId !== null && b.userId !== actorId) return forbidden();
			if (actorId !== null) {
				const scope = await checkKeyPermissions(actorId, permissions, config);
				if (!scope.ok) {
					return json({ error: "permissions_not_grantable", denied: scope.denied }, 403);
				}
			}
			const expiresAt = parseKeyExpiry(b.expiresAt);
			if (expiresAt === null) return json({ error: "Invalid expiresAt" }, 400);
			const result = await create({
				userId: b.userId,
				name: b.name,
				permissions,
				expiresAt,
			});
			return json(result, 201);
		}

		const listMatch = /^\/auth\/api-keys\/([^/]+)$/.exec(pathname);
		if (method === "GET" && listMatch) {
			const userId = decodeURIComponent(listMatch[1] ?? "");
			if (actorId !== null && userId !== actorId) return forbidden();
			const keys = await list(userId);
			return json(keys);
		}

		const deleteMatch = /^\/auth\/api-keys\/([^/]+)$/.exec(pathname);
		if (method === "DELETE" && deleteMatch) {
			const keyId = decodeURIComponent(deleteMatch[1] ?? "");
			if (!(await ownsKey(keyId))) return forbidden();
			await revoke(keyId);
			return json({ success: true });
		}

		const rotateMatch = /^\/auth\/api-keys\/([^/]+)\/rotate$/.exec(pathname);
		if (method === "POST" && rotateMatch) {
			const keyId = decodeURIComponent(rotateMatch[1] ?? "");
			if (!(await ownsKey(keyId))) return forbidden();
			try {
				const result = await rotate(keyId);
				return json(result);
			} catch (err) {
				return json({ error: err instanceof Error ? err.message : "Unknown error" }, 404);
			}
		}

		return null;
	}

	return {
		create,
		validate,
		validateWithScope,
		list,
		revoke,
		rotate,
		handleRequest,
	};
}
