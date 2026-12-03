/** Session family storage over Drizzle. Times are whole epoch seconds. */

import { and, desc, eq, inArray, isNull, ne } from "drizzle-orm";
import { claimCount } from "../../db/claim.js";
import type { Database } from "../../db/database.js";
import { sessionFamilies, sessionFamilyTokens } from "../../db/schema.js";

export type FamilyRow = typeof sessionFamilies.$inferSelect;
export type FamilyInsert = typeof sessionFamilies.$inferInsert;
type TokenInsert = typeof sessionFamilyTokens.$inferInsert;

export interface FamilyAdvance {
	familyId: string;
	fromGeneration: number;
	parentGeneration: number;
	rerotate: boolean;
	verifierHash: string;
	securityStamp: string;
	sessionId: string;
	fromSessionId: string;
	userAgent: string;
	ip: string;
	at: number;
	idleTimeoutSeconds: number;
	expiresAt: number;
}

export interface FamilyStore {
	create(family: FamilyInsert): Promise<void>;
	byId(id: string): Promise<FamilyRow | null>;
	/** The family whose current session is `sessionId`, else the one that held it just before. */
	bySessionId(sessionId: string): Promise<FamilyRow | null>;
	tokenGeneration(familyId: string, verifierHash: string): Promise<number | null>;
	/** Inserts a history row. An identical existing row is not an error. */
	addToken(token: TokenInsert): Promise<void>;
	/** One conditional UPDATE, so instances agree on a single winner. Returns the affected count. */
	advance(input: FamilyAdvance): Promise<number>;
	markUsed(sessionId: string, at: number): Promise<void>;
	rebind(familyId: string, from: string, to: string): Promise<number>;
	/** Keeps an earlier revocation. Returns how many rows this call revoked. */
	revoke(id: string, reason: string, at: number): Promise<number>;
	forget(id: string, at: number): Promise<number>;
	rename(id: string, label: string): Promise<void>;
	/** Replaces the security stamp of a user's families that hold one of `from`. */
	restamp(userId: string, from: string[], to: string): Promise<void>;
	/** Unrevoked families of a user, forgotten ones included, newest first. */
	listUnrevoked(userId: string, exceptSessionId?: string): Promise<FamilyRow[]>;
	/** Deletes every family and token row of a user, for erasure of personal data. */
	eraseUser(userId: string): Promise<void>;
}

export function createFamilyStore(db: Database): FamilyStore {
	const f = sessionFamilies;
	const t = sessionFamilyTokens;

	async function tokenGeneration(familyId: string, verifierHash: string): Promise<number | null> {
		const rows = await db
			.select({ generation: t.generation })
			.from(t)
			.where(and(eq(t.familyId, familyId), eq(t.verifierHash, verifierHash)));
		return rows[0]?.generation ?? null;
	}

	async function addToken(token: TokenInsert): Promise<void> {
		try {
			await db.insert(t).values(token);
		} catch (error) {
			// A parallel refresh derived the same row. Anything else still throws.
			if ((await tokenGeneration(token.familyId, token.verifierHash)) === null) throw error;
		}
	}

	return {
		tokenGeneration,
		addToken,
		async create(family) {
			await db.insert(f).values(family);
			try {
				await addToken({
					familyId: family.id,
					verifierHash: family.verifierHash,
					generation: family.generation,
					createdAt: family.createdAt,
				});
			} catch (error) {
				await db.delete(f).where(eq(f.id, family.id));
				throw error;
			}
		},
		async byId(id) {
			return (await db.select().from(f).where(eq(f.id, id)))[0] ?? null;
		},
		async bySessionId(sessionId) {
			const current = await db.select().from(f).where(eq(f.sessionId, sessionId));
			if (current[0]) return current[0];
			return (await db.select().from(f).where(eq(f.previousSessionId, sessionId)))[0] ?? null;
		},
		advance(input) {
			return claimCount(
				db
					.update(f)
					.set({
						generation: input.fromGeneration + 1,
						parentGeneration: input.parentGeneration,
						...(input.rerotate && { rerotatedFrom: input.parentGeneration }),
						verifierHash: input.verifierHash,
						securityStamp: input.securityStamp,
						sessionId: input.sessionId,
						previousSessionId: input.fromSessionId,
						userAgent: input.userAgent,
						ip: input.ip,
						rotatedAt: input.at,
						lastUsedAt: input.at,
						usedAt: null,
						idleTimeoutSeconds: input.idleTimeoutSeconds,
						expiresAt: input.expiresAt,
					})
					.where(
						and(
							eq(f.id, input.familyId),
							eq(f.generation, input.fromGeneration),
							eq(f.sessionId, input.fromSessionId),
							isNull(f.revokedAt),
							isNull(f.forgottenAt),
							input.rerotate ? ne(f.rerotatedFrom, input.parentGeneration) : undefined,
						),
					),
				{ id: f.id },
			);
		},
		async markUsed(sessionId, at) {
			await db
				.update(f)
				.set({ usedAt: at, lastUsedAt: at })
				.where(and(eq(f.sessionId, sessionId), isNull(f.usedAt), isNull(f.revokedAt)));
		},
		rebind(familyId, from, to) {
			return claimCount(
				db
					.update(f)
					.set({ sessionId: to, previousSessionId: from })
					.where(and(eq(f.id, familyId), eq(f.sessionId, from), isNull(f.revokedAt))),
				{ id: f.id },
			);
		},
		revoke(id, reason, at) {
			return claimCount(
				db
					.update(f)
					.set({ revokedAt: at, revokeReason: reason })
					.where(and(eq(f.id, id), isNull(f.revokedAt))),
				{ id: f.id },
			);
		},
		forget(id, at) {
			return claimCount(
				db
					.update(f)
					.set({ forgottenAt: at })
					.where(and(eq(f.id, id), isNull(f.revokedAt), isNull(f.forgottenAt))),
				{ id: f.id },
			);
		},
		async rename(id, label) {
			await db.update(f).set({ label }).where(eq(f.id, id));
		},
		async restamp(userId, from, to) {
			await db
				.update(f)
				.set({ securityStamp: to })
				.where(and(eq(f.userId, userId), inArray(f.securityStamp, from), isNull(f.revokedAt)));
		},
		listUnrevoked(userId, exceptSessionId) {
			return db
				.select()
				.from(f)
				.where(
					and(
						eq(f.userId, userId),
						isNull(f.revokedAt),
						exceptSessionId ? ne(f.sessionId, exceptSessionId) : undefined,
					),
				)
				.orderBy(desc(f.createdAt), desc(f.id));
		},
		async eraseUser(userId) {
			const ids = (await db.select({ id: f.id }).from(f).where(eq(f.userId, userId))).map(
				(r) => r.id,
			);
			if (ids.length > 0) await db.delete(t).where(inArray(t.familyId, ids));
			await db.delete(f).where(eq(f.userId, userId));
		},
	};
}
