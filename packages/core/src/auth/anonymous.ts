/**
 * Anonymous authentication for TheAuth.
 * This satisfies the NOT NULL UNIQUE constraint on the email column while keeping them easily identifiable.
 *
 * @example
 * ```typescript
 * const anon = createAnonymousAuthModule(config, db, sessionManager);
 *
 * // On first visit
 * const { userId, sessionToken } = await anon.createAnonymousUser();
 *
 * // Later, when user signs up
 * await anon.upgradeUser(userId, { email: 'alice@example.com', name: 'Alice' });
 * ```
 */

import { and, eq, lt } from "drizzle-orm";
import { z } from "zod";
import type { Database } from "../db/database.js";
import type { IdSource } from "../db/id-generation.js";
import { defaultIdSource } from "../db/id-generation.js";
import { sessions, users } from "../db/schema.js";
import type { DatabaseHookRunner } from "../hooks/database-hooks.js";
import { createDatabaseHookRunner } from "../hooks/database-hooks.js";
import { withUserUpdate } from "../hooks/user-update-hooks.js";
import type { SessionManager } from "../session/session.js";
import { isInternalEmail, normalizeEmail } from "./normalize-email.js";

export interface AnonymousAuthConfig {
	/** How long anonymous sessions last in seconds (default: 86400 = 24 hours) */
	sessionTtlSeconds?: number;
	/** Whether to allow anonymous users to create agents (default: false) */
	allowAgentCreation?: boolean;
}

export interface AnonymousAuthModule {
	/** Create an anonymous user and a session. */
	createAnonymousUser(): Promise<{ userId: string; sessionToken: string }>;
	/** Upgrade an anonymous user to a real account by setting their email. */
	upgradeUser(anonymousUserId: string, upgrade: { email: string; name?: string }): Promise<void>;
	/** Check if a user was created as anonymous and has not been upgraded. */
	isAnonymous(userId: string): Promise<boolean>;
	/** Delete anonymous users older than `maxAgeMs` and their sessions. Returns the number of users removed. */
	cleanup(maxAgeMs?: number): Promise<number>;
}

const DEFAULT_SESSION_TTL_SECONDS = 60 * 60 * 24; // 24 hours
const DEFAULT_MAX_AGE_MS = 1000 * 60 * 60 * 24; // 24 hours
const ANONYMOUS_EMAIL_DOMAIN = "theauth.anonymous";
const emailShape = z.string().email().max(320);

export function createAnonymousAuthModule(
	config: AnonymousAuthConfig,
	db: Database,
	sessionManager: SessionManager,
	ids: IdSource = defaultIdSource(),
	databaseHooks: DatabaseHookRunner = createDatabaseHookRunner(undefined),
): AnonymousAuthModule {
	const sessionTtlSeconds = config.sessionTtlSeconds ?? DEFAULT_SESSION_TTL_SECONDS;

	async function createAnonymousUser(): Promise<{ userId: string; sessionToken: string }> {
		const userId = ids.newId("user");
		const now = new Date();

		let storedEmail = `anon_${userId}@${ANONYMOUS_EMAIL_DOMAIN}`;
		let storedName: string | null = null;
		let storedMetadata: Record<string, unknown> = { anonymous: true };
		if (databaseHooks.has("user", "create")) {
			const hooked = await databaseHooks.before("user", "create", {
				id: userId,
				email: storedEmail,
				name: null,
				metadata: storedMetadata,
			});
			storedEmail = hooked.email;
			storedName = hooked.name;
			// The anonymous flag decides who may upgrade this user, a hook cannot drop it.
			storedMetadata = { ...(hooked.metadata ?? {}), anonymous: true };
		}

		await db.insert(users).values({
			id: userId,
			email: storedEmail,
			name: storedName,
			metadata: storedMetadata,
			createdAt: now,
			updatedAt: now,
		});
		await databaseHooks.after("user", "create", {
			id: userId,
			email: storedEmail,
			name: storedName,
			metadata: storedMetadata,
		});

		const { token } = await sessionManager.create(userId, {
			anonymous: true,
			ttl: sessionTtlSeconds,
		});

		return { userId, sessionToken: token };
	}

	async function upgradeUser(
		anonymousUserId: string,
		upgrade: { email: string; name?: string },
	): Promise<void> {
		const email = normalizeEmail(upgrade.email);
		if (!emailShape.safeParse(email).success || isInternalEmail(email)) {
			throw new Error("Invalid email address");
		}

		const rows = await db
			.select({ id: users.id, metadata: users.metadata })
			.from(users)
			.where(eq(users.id, anonymousUserId));

		const row = rows[0];
		if (!row) {
			throw new Error(`User not found: ${anonymousUserId}`);
		}

		const isAnon =
			row.metadata !== null &&
			typeof row.metadata === "object" &&
			(row.metadata as Record<string, unknown>).anonymous === true;

		if (!isAnon) {
			throw new Error(`User ${anonymousUserId} is not an anonymous user`);
		}

		// Rebuild metadata without the anonymous flag (no delete operator).
		const { anonymous: _anon, ...rest } = row.metadata as Record<string, unknown>;
		void _anon;
		const updatedMetadata: Record<string, unknown> = rest;

		const nextMetadata = Object.keys(updatedMetadata).length > 0 ? updatedMetadata : null;
		await withUserUpdate(
			databaseHooks,
			db,
			anonymousUserId,
			{ email, name: upgrade.name ?? null, metadata: nextMetadata },
			async (hooked) => {
				await db
					.update(users)
					.set({ updatedAt: new Date(), ...hooked })
					.where(eq(users.id, anonymousUserId));
			},
		);
	}

	async function isAnonymous(userId: string): Promise<boolean> {
		const rows = await db
			.select({ metadata: users.metadata })
			.from(users)
			.where(eq(users.id, userId));

		const row = rows[0];
		if (!row) return false;

		return (
			row.metadata !== null &&
			typeof row.metadata === "object" &&
			(row.metadata as Record<string, unknown>).anonymous === true
		);
	}

	async function cleanup(maxAgeMs?: number): Promise<number> {
		const cutoff = new Date(Date.now() - (maxAgeMs ?? DEFAULT_MAX_AGE_MS));

		// Find anonymous users older than cutoff.
		const allUsers = await db
			.select({
				id: users.id,
				email: users.email,
				metadata: users.metadata,
				createdAt: users.createdAt,
			})
			.from(users)
			.where(lt(users.createdAt, cutoff));

		const anonymousUserIds = allUsers
			.filter(
				(u) =>
					u.email.endsWith(`@${ANONYMOUS_EMAIL_DOMAIN}`) &&
					u.metadata !== null &&
					typeof u.metadata === "object" &&
					(u.metadata as Record<string, unknown>).anonymous === true,
			)
			.map((u) => u.id);

		if (anonymousUserIds.length === 0) return 0;

		// Delete sessions first (FK constraint).
		for (const userId of anonymousUserIds) {
			await db.delete(sessions).where(eq(sessions.userId, userId));
			await db.delete(users).where(and(eq(users.id, userId)));
		}

		return anonymousUserIds.length;
	}

	return { createAnonymousUser, upgradeUser, isAnonymous, cleanup };
}
