/** Which bans SCIM may set and clear, and which accounts share the address being provisioned. */

import { and, ne, sql } from "drizzle-orm";
import type { Database } from "../db/database.js";
import { users } from "../db/schema.js";
import { normalizeEmail } from "./normalize-email.js";
import type { UserRow } from "./scim-types.js";

const SCIM_BAN_REASON = "scim_deactivated";

/** Inert user that owns groups created over SCIM. Not a directory user. */
export const SCIM_GROUP_OWNER_ID = "u_scim_group_owner";

/** Expiry of someone else's temporary ban, held while a deactivation suspends it. */
export const SAVED_EXPIRY = "scim:banExpiresAt";

export interface ActiveChange {
	columns: { banned?: number; banReason?: string | null; banExpiresAt?: Date | null };
	metadata: Record<string, unknown>;
}

/** Rows written before SCIM recorded a reason carry only the `scim:active` flag. */
function isScimBan(row: UserRow): boolean {
	if (row.banReason === SCIM_BAN_REASON) return true;
	const meta = row.metadata ?? {};
	return (
		!row.banReason && !row.banExpiresAt && meta["scim:active"] === false && !("scim:ban" in meta)
	);
}

/** Columns and metadata for a SCIM `active` value. A ban someone else placed is never lifted. */
export function scimActiveChange(row: UserRow, active: boolean, deactivate = true): ActiveChange {
	const lapsed = row.banned === 1 && !!row.banExpiresAt && row.banExpiresAt.getTime() <= Date.now();
	const metadata: Record<string, unknown> = { "scim:active": active };
	const clear = { banned: 0, banReason: null, banExpiresAt: null };

	if (active) {
		const saved = row.metadata?.[SAVED_EXPIRY] as { at: string; reason: string | null } | undefined;
		if (saved && row.banned === 1 && !row.banExpiresAt && row.banReason === saved.reason) {
			const until = new Date(saved.at);
			// A temporary ban that ran out while suspended is over.
			if (until.getTime() <= Date.now()) {
				return {
					columns: clear,
					metadata: { ...metadata, "scim:ban": false, [SAVED_EXPIRY]: null },
				};
			}
			return {
				columns: { banExpiresAt: until },
				metadata: { ...metadata, [SAVED_EXPIRY]: null },
			};
		}
		if (row.banned !== 1 || !(lapsed || isScimBan(row))) return { columns: {}, metadata };
		return { columns: clear, metadata: { ...metadata, "scim:ban": false } };
	}
	if (!deactivate) return { columns: {}, metadata };
	if (row.banned !== 1 || lapsed || isScimBan(row)) {
		return {
			columns: { banned: 1, banReason: SCIM_BAN_REASON, banExpiresAt: null },
			metadata: { ...metadata, "scim:ban": true, [SAVED_EXPIRY]: null },
		};
	}
	// Already banned by someone else: keep their reason, but it must not expire under a deactivation.
	return {
		columns: { banExpiresAt: null },
		metadata: {
			...metadata,
			"scim:ban": false,
			...(row.banExpiresAt && {
				[SAVED_EXPIRY]: { at: row.banExpiresAt.toISOString(), reason: row.banReason },
			}),
		},
	};
}

/** Other accounts on the same address in another letter case. Offboarding has to reach them. */
export async function sameAddressUsers(
	db: Database,
	userId: string,
	email: string,
): Promise<UserRow[]> {
	return (await db
		.select()
		.from(users)
		.where(
			and(sql`lower(${users.email}) = ${normalizeEmail(email)}`, ne(users.id, userId)),
		)) as UserRow[];
}

/**
 * The address to store. An older mixed case row keeps its spelling while another account holds the
 * lowercase one. Null means the address belongs to someone else.
 */
export async function storableEmail(
	db: Database,
	userId: string,
	existing: string,
	requested: string,
): Promise<string | null> {
	const next = normalizeEmail(requested);
	if (next === existing) return next;
	const taken = await sameAddressUsers(db, userId, next);
	if (taken.length === 0) return next;
	return normalizeEmail(existing) === next ? existing : null;
}
