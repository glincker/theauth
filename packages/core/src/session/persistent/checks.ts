/** The checks every refresh repeats: user state, security stamp, then the consumer veto. */

import { eq } from "drizzle-orm";
import { users } from "../../db/schema.js";
import { refuseBannedUser } from "../banned.js";
import type { PersistContext } from "./context.js";
import { revokeFamily } from "./context.js";
import { familyView } from "./family.js";
import { matchStamp } from "./stamp.js";
import type { FamilyRow } from "./store.js";
import type { RefreshErrorCode } from "./types.js";

export type CheckResult = { ok: true; stamp: string } | { ok: false; code: RefreshErrorCode };

/** Store errors throw, which the caller reports as unavailable without revoking anything. */
export async function runRefreshChecks(
	ctx: PersistContext,
	family: FamilyRow,
): Promise<CheckResult> {
	const end = async (reason: string, code: RefreshErrorCode): Promise<CheckResult> => {
		await revokeFamily(ctx, family.id, reason);
		return { ok: false, code };
	};
	const user = (
		await ctx.db
			.select({
				id: users.id,
				email: users.email,
				name: users.name,
				forcePasswordReset: users.forcePasswordReset,
			})
			.from(users)
			.where(eq(users.id, family.userId))
	)[0];
	if (!user) return end("user_deleted", "refresh_denied");
	if (Number(user.forcePasswordReset) === 1 || (await refuseBannedUser(ctx.db, user.id))) {
		return end("account_disabled", "refresh_denied");
	}
	const stamp = await matchStamp(ctx, user.id, family.securityStamp);
	if (stamp === null) return end("security_changed", "remember_invalid");
	const check = ctx.config.options.check;
	if (!check) return { ok: true, stamp };
	const decision = await check({
		user: { id: user.id, email: user.email, name: user.name },
		family: familyView(family, { live: false, current: true }),
	});
	if (decision === "allow") return { ok: true, stamp };
	if (decision === "revoke") return end("policy", "refresh_denied");
	return { ok: false, code: "refresh_denied" };
}
