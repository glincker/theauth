/** Per user security stamp: a change of password or second factor ends devices created before it. */

import { eq } from "drizzle-orm";
import { totpRecords, usernameAccounts } from "../../db/schema.js";
import type { PersistContext } from "./context.js";
import { mac, sameText } from "./token.js";

async function stampInput(
	ctx: PersistContext,
	userId: string,
	passwordHash?: string,
): Promise<string> {
	let password = "";
	if (ctx.features.username) {
		const rows = await ctx.db
			.select({ hash: usernameAccounts.passwordHash })
			.from(usernameAccounts)
			.where(eq(usernameAccounts.userId, userId));
		password = rows[0] ? (passwordHash ?? rows[0].hash) : "";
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

/** Runs a rehash write and moves the devices that matched the old stamp over to the new one. */
export async function carryStamps(
	ctx: PersistContext,
	userId: string,
	passwordHash: string,
	write: () => Promise<unknown>,
): Promise<void> {
	const before = await stampInput(ctx, userId);
	// The new input comes from the hash being written, so a concurrent real change is not adopted.
	const after = await stampInput(ctx, userId, passwordHash);
	const secrets = [ctx.config.secret, ...ctx.config.previousSecrets];
	const old = await Promise.all(secrets.map((secret) => mac(secret, before)));
	const next = await mac(ctx.config.secret, after);
	await write();
	await ctx.store.restamp(userId, old, next);
}
