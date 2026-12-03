/** Regression tests for persistent session edge cases. */

import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { sessionFamilies } from "../src/db/schema.js";
import type { World } from "./persistent/world.js";
import {
	call,
	createUser,
	createWorld,
	passwordSignIn,
	REMEMBER_COOKIE,
	SESSION_COOKIE,
} from "./persistent/world.js";

const refresh = (world: World, cookies: Record<string, string | undefined>) =>
	call(world, "POST", "/auth/session/refresh", { cookies });

async function familyOf(world: World, token: string | undefined) {
	const id = token?.split(".")[0] ?? "";
	return (await world.db.select().from(sessionFamilies).where(eq(sessionFamilies.id, id)))[0];
}

async function signedIn(options: Parameters<typeof createWorld>[0] = {}) {
	const world = await createWorld(options);
	const alice = await createUser(world, "alice");
	const reply = await passwordSignIn(world, alice);
	expect(reply.status).toBe(200);
	return { world, alice, reply };
}

describe("refresh beside another live session", () => {
	it.each([
		["revoked", { revokedAt: 1 }],
		["forgotten", { forgottenAt: 1 }],
		["expired", { expiresAt: 1 }],
	])("refuses a %s family and clears the remember cookie", async (_name, change) => {
		const { world, alice, reply } = await signedIn();
		const other = await passwordSignIn(world, alice, {});
		const family = await familyOf(world, reply.cookies[REMEMBER_COOKIE]);
		await world.db
			.update(sessionFamilies)
			.set(change)
			.where(eq(sessionFamilies.id, family?.id ?? ""));
		const result = await refresh(world, {
			[SESSION_COOKIE]: other.cookies[SESSION_COOKIE],
			[REMEMBER_COOKIE]: reply.cookies[REMEMBER_COOKIE],
		});
		expect([result.status, result.code]).toEqual([401, "remember_invalid"]);
		expect(result.cleared).toContain(REMEMBER_COOKIE);
		expect(result.cleared).not.toContain(SESSION_COOKIE);
	});
});
