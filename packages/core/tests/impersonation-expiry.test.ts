import { describe, expect, it } from "vitest";
import { createAdminModule } from "../src/auth/admin.js";
import { sessionFixture } from "./session-fixture.js";

const HOUR = 60 * 60 * 1000;

async function setup() {
	const fx = await sessionFixture(["admin", "target"]);
	const admin = createAdminModule({ adminUserIds: ["admin"] }, fx.db, fx.sessions);
	return { ...fx, admin };
}

describe("impersonation sessions expire", () => {
	it("creates a session that ends after the impersonation lifetime", async () => {
		const { admin, sessions } = await setup();
		const result = await admin.impersonate("admin", "target");
		const stored = await sessions.validate(result.session.token);
		expect(stored?.expiresAt.getTime()).toBeLessThanOrEqual(Date.now() + HOUR);
		// The column stores whole seconds.
		const drift = result.session.expiresAt.getTime() - (stored?.expiresAt.getTime() ?? 0);
		expect(Math.abs(drift)).toBeLessThan(1000);
	});

	it("never outlives the normal session lifetime", async () => {
		const fx = await sessionFixture(["admin", "target"], { maxAge: 60 });
		const admin = createAdminModule({ adminUserIds: ["admin"] }, fx.db, fx.sessions);
		const result = await admin.impersonate("admin", "target");
		expect(result.session.expiresAt.getTime()).toBeLessThanOrEqual(Date.now() + 60_000);
	});

	it("rejects a long lived impersonation session issued earlier", async () => {
		const { sessions, tokenFor } = await setup();
		const token = await tokenFor("target", {
			sessionType: "impersonation",
			impersonationExpiresAt: new Date(Date.now() - 1000).toISOString(),
		});
		expect(await sessions.validate(token)).toBeNull();
		expect(await sessions.list("target")).toEqual([]);
	});
});
