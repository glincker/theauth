/** Per user security stamp: a change of password or second factor ends devices created before it. */

import { eq } from "drizzle-orm";
import { totpRecords, usernameAccounts } from "../../db/schema.js";
import type { PersistContext } from "./context.js";
import { mac, sameText } from "./token.js";

async function stampInput(ctx: PersistContext, userId: string): Promise<string> {
	let password = "";
	if (ctx.features.username) {
		const rows = await ctx.db
			.select({ hash: usernameAccounts.passwordHash })
			.from(usernameAccounts)
			.where(eq(usernameAccounts.userId, userId));
		password = rows[0]?.hash ?? "";
	}
	let totp = "off";
	if (ctx.features.totp) {
		const row = (await ctx.db.select().from(totpRecords).where(eq(totpRecords.userId, userId)))[0];
		// Enrolment time only: updatedAt also moves when a backup code is used, which is no reset.
		if (row?.enabled) totp = `on:${row.createdAt.getTime()}`;
	}
	return `stamp|${userId}|${password}|${totp}`;
}

export async function securityStamp(ctx: PersistContext, userId: string): Promise<string> {
	return mac(ctx.config.secret, await stampInput(ctx, userId));
}

/** Accepts a stamp made with a previous secret and returns the current one, or null on a change. */
export async function matchStamp(
	ctx: PersistContext,
	userId: string,
	stored: string,
): Promise<string | null> {
	const input = await stampInput(ctx, userId);
	const current = await mac(ctx.config.secret, input);
	if (sameText(current, stored)) return current;
	for (const secret of ctx.config.previousSecrets) {
		if (sameText(await mac(secret, input), stored)) return current;
	}
	return null;
}
