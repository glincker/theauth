/** `multiSession.revokeOtherSessions` ends remembered devices that have no live session. */

import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { sessionFamilies, sessions } from "../src/db/schema.js";
import { createMultiSessionModule } from "../src/session/multi-session.js";
import type { Reply, World } from "./persistent/world.js";
import {
	call,
	createUser,
	createWorld,
	passwordSignIn,
	REMEMBER_COOKIE,
	SESSION_COOKIE,
} from "./persistent/world.js";

const refresh = (world: World, remember: string | undefined) =>
	call(world, "POST", "/auth/session/refresh", { cookies: { [REMEMBER_COOKIE]: remember } });

async function sessionOf(world: World, reply: Reply) {
	const auth = world.instance().auth;
	const session = await auth.auth.session?.validate(reply.cookies[SESSION_COOKIE] ?? "");
	if (!session) throw new Error("no session");
	return session;
}

function moduleFor(world: World) {
	const manager = world.instance().auth.auth.session;
	if (!manager) throw new Error("no session manager");
	return createMultiSessionModule({}, world.db, manager);
}

/** A device whose session has lapsed, so only its remember token is left. */
async function dormant(world: World, reply: Reply, how: "expired" | "swept") {
	const { id } = await sessionOf(world, reply);
	if (how === "swept") await world.db.delete(sessions).where(eq(sessions.id, id));
	else
		await world.db
			.update(sessions)
			.set({ expiresAt: new Date(0) })
			.where(eq(sessions.id, id));
}

describe("multiSession.revokeOtherSessions with persistent sessions", () => {
	it.each(["expired", "swept"] as const)("ends a dormant device (%s session)", async (how) => {
		const world = await createWorld();
		const alice = await createUser(world, "alice");
		const asleep = await passwordSignIn(world, alice);
		const live = await passwordSignIn(world, alice);
		const current = await passwordSignIn(world, alice);
		await dormant(world, asleep, how);

		const count = await moduleFor(world).revokeOtherSessions(
			alice.id,
			(await sessionOf(world, current)).id,
		);

		expect(count).toBe(1);
		expect((await refresh(world, asleep.cookies[REMEMBER_COOKIE])).code).toBe("remember_invalid");
		expect((await refresh(world, live.cookies[REMEMBER_COOKIE])).code).toBe("remember_invalid");
		expect((await refresh(world, current.cookies[REMEMBER_COOKIE])).status).toBe(200);
		const rows = await world.db.select().from(sessionFamilies);
		expect(rows.filter((row) => row.revokedAt === null)).toHaveLength(1);
	});

	it("leaves other users alone", async () => {
		const world = await createWorld();
		const alice = await createUser(world, "alice");
		const bob = await createUser(world, "bob");
		const other = await passwordSignIn(world, bob);
		const current = await passwordSignIn(world, alice);
		await moduleFor(world).revokeOtherSessions(alice.id, (await sessionOf(world, current)).id);
		expect((await refresh(world, other.cookies[REMEMBER_COOKIE])).status).toBe(200);
	});

	it("still revokes sessions while persistent sessions are off", async () => {
		const world = await createWorld({ persistent: false });
		const alice = await createUser(world, "alice");
		const other = await passwordSignIn(world, alice, {});
		const current = await passwordSignIn(world, alice, {});
		const count = await moduleFor(world).revokeOtherSessions(
			alice.id,
			(await sessionOf(world, current)).id,
		);
		expect(count).toBe(1);
		const auth = world.instance().auth;
		expect(await auth.auth.session?.validate(other.cookies[SESSION_COOKIE] ?? "")).toBeNull();
	});
});
