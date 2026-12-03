import { index, primaryKey, sqliteTable, text } from "drizzle-orm/sqlite-core";
import type { AuthEvent } from "../../session/auth-context.js";
import { bigintNumber, json } from "./columns.js";
import { users } from "./core.js";

/** One remembered device sign-in. All times are whole epoch seconds. */
export const sessionFamilies = sqliteTable(
	"theauth_session_families",
	{
		id: text("id").primaryKey(),
		userId: text("user_id")
			.notNull()
			.references(() => users.id, { onDelete: "cascade" }),
		sessionId: text("session_id").notNull(),
		/** The session held before the last rotation or rebind, so revoking it still ends the device. */
		previousSessionId: text("previous_session_id"),
		generation: bigintNumber("generation").notNull(),
		parentGeneration: bigintNumber("parent_generation").notNull(),
		rerotatedFrom: bigintNumber("rerotated_from").notNull(),
		verifierHash: text("verifier_hash").notNull(),
		securityStamp: text("security_stamp").notNull(),
		method: text("method").notNull(),
		authMethods: json<AuthEvent[]>("auth_methods").notNull(),
		authTime: bigintNumber("auth_time").notNull(),
		userAgent: text("user_agent").notNull(),
		ip: text("ip").notNull(),
		label: text("label").notNull(),
		createdAt: bigintNumber("created_at").notNull(),
		rotatedAt: bigintNumber("rotated_at").notNull(),
		lastUsedAt: bigintNumber("last_used_at").notNull(),
		usedAt: bigintNumber("used_at"),
		idleTimeoutSeconds: bigintNumber("idle_timeout_seconds").notNull(),
		expiresAt: bigintNumber("expires_at").notNull(),
		forgottenAt: bigintNumber("forgotten_at"),
		revokedAt: bigintNumber("revoked_at"),
		revokeReason: text("revoke_reason").notNull(),
	},
	(t) => [
		index("theauth_session_families_user").on(t.userId),
		index("theauth_session_families_session").on(t.sessionId),
		index("theauth_session_families_previous").on(t.previousSessionId),
		index("theauth_session_families_expires").on(t.expiresAt),
	],
);

/** Hash history of every remember token a family has had. */
export const sessionFamilyTokens = sqliteTable(
	"theauth_session_family_tokens",
	{
		familyId: text("family_id")
			.notNull()
			.references(() => sessionFamilies.id, { onDelete: "cascade" }),
		verifierHash: text("verifier_hash").notNull(),
		generation: bigintNumber("generation").notNull(),
		createdAt: bigintNumber("created_at").notNull(),
	},
	(t) => [primaryKey({ columns: [t.familyId, t.verifierHash] })],
);
