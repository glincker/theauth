/** What every persistent session operation needs. Built once per instance. */

import type { Database } from "../../db/database.js";
import type { EnabledFeatures } from "../../db/migrate/features.js";
import type { DatabaseHookRunner } from "../../hooks/database-hooks.js";
import type { TheAuthLogger } from "../../observability/types.js";
import type { SessionManager } from "../session.js";
import type { ResolvedPersistentConfig } from "./config.js";
import type { FamilyRow, FamilyStore } from "./store.js";
import type { RememberMethod } from "./types.js";

export interface PersistContext {
	config: ResolvedPersistentConfig;
	db: Database;
	store: FamilyStore;
	features: EnabledFeatures;
	databaseHooks: DatabaseHookRunner;
	logger: TheAuthLogger;
	/** Session signing secret, so refreshed tokens validate like any other. */
	sessionSecret: string;
	sessionSeconds: number;
	sessionIdleMs: number | undefined;
	/** Whole seconds, so every instance computes the same cookie expiry from stored times. */
	clock(): number;
	/** Applies `maxConcurrent` before a rotation mints a session. False when the cap refuses it. */
	admit(userId: string, replacing: string): Promise<boolean>;
	/** The manager without the cascade wrapper, so ending a family never loops back into itself. */
	sessions(): SessionManager;
}

/** Ends one family. The family is marked first, so a racing refresh loses its write or sees it. */
export async function revokeFamily(
	ctx: PersistContext,
	familyId: string,
	reason: string,
	options: { keepSession?: boolean } = {},
): Promise<FamilyRow | null> {
	await ctx.store.revoke(familyId, reason, ctx.clock());
	const family = await ctx.store.byId(familyId);
	if (family && !options.keepSession) await ctx.sessions().revoke(family.sessionId);
	return family;
}

/** Per user lifetimes in seconds. The hook can only shorten them. */
export async function limitsFor(
	ctx: PersistContext,
	userId: string,
	method: RememberMethod,
): Promise<{ idle: number; absolute: number }> {
	let idle = ctx.config.idleSeconds;
	let absolute = ctx.config.absoluteSeconds;
	const hook = ctx.config.options.limits;
	if (!hook) return { idle, absolute };
	const limits = await hook({ userId, method });
	const shorter = (current: number, ms: number | undefined): number => {
		if (ms === undefined || !(ms > 0)) return current;
		return Math.min(current, Math.max(1, Math.floor(ms / 1000)));
	};
	idle = shorter(idle, limits.idleTimeoutMs);
	absolute = shorter(absolute, limits.absoluteLifetimeMs);
	return { idle, absolute };
}
