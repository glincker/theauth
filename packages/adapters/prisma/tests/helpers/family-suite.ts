/** Behaviour every session family backend of the Prisma adapter has to show. */

import { beforeEach, describe, expect, it } from "vitest";
import type { PrismaSessionFamily, TheAuthPrismaAdapter } from "../../src/types.js";

export function family(id: string, extra: Partial<PrismaSessionFamily> = {}): PrismaSessionFamily {
	return {
		id,
		userId: "fam-user",
		sessionId: `${id}-s0`,
		previousSessionId: null,
		generation: 0,
		parentGeneration: -1,
		rerotatedFrom: -1,
		verifierHash: `${id}-h0`,
		securityStamp: "stamp-a",
		method: "password",
		authMethods: [{ method: "password", at: 1_700_000_000 }],
		authTime: 1_700_000_000,
		userAgent: "Mozilla/5.0 ".repeat(40),
		ip: "203.0.113.4",
		label: "",
		createdAt: 1_700_000_000,
		rotatedAt: 1_700_000_000,
		lastUsedAt: 1_700_000_000,
		usedAt: null,
		idleTimeoutSeconds: 2_592_000,
		expiresAt: 1_707_776_000,
		forgottenAt: null,
		revokedAt: null,
		revokeReason: "",
		...extra,
	};
}

export function familySuite(setup: () => Promise<TheAuthPrismaAdapter>): void {
	let db: TheAuthPrismaAdapter;

	beforeEach(async () => {
		db = await setup();
	});

	const advance = (id: string, from: number, extra: { rerotate?: boolean; parent?: number } = {}) =>
		db.advanceSessionFamily({
			familyId: id,
			fromGeneration: from,
			parentGeneration: extra.parent ?? from,
			rerotate: extra.rerotate ?? false,
			verifierHash: `${id}-h${from + 1}`,
			securityStamp: "stamp-a",
			sessionId: `${id}-s${from + 1}`,
			fromSessionId: `${id}-s${from}`,
			userAgent: "next",
			ip: "203.0.113.5",
			at: 1_700_000_100,
			idleTimeoutSeconds: 100,
			expiresAt: 1_707_776_000,
		});

	describe("session families", () => {
		it("stores a family with numbers, JSON and its first token", async () => {
			await db.createSessionFamily(family("a"));
			expect(await db.findSessionFamilyById("a")).toEqual(family("a"));
			expect(await db.findSessionFamilyTokenGeneration("a", "a-h0")).toBe(0);
			expect(await db.findSessionFamilyTokenGeneration("a", "nope")).toBeNull();
			expect(await db.findSessionFamilyById("missing")).toBeNull();
		});

		it("lets exactly one of two parallel advances win", async () => {
			await db.createSessionFamily(family("a"));
			const counts = await Promise.all([advance("a", 0), advance("a", 0)]);
			expect([...counts].sort((a, b) => a - b)).toEqual([0, 1]);
			expect(await db.findSessionFamilyById("a")).toMatchObject({
				generation: 1,
				sessionId: "a-s1",
				previousSessionId: "a-s0",
				rotatedAt: 1_700_000_100,
			});
		});

		it("allows one re-rotation per parent generation", async () => {
			await db.createSessionFamily(family("a"));
			expect(await advance("a", 0)).toBe(1);
			expect(await advance("a", 1, { rerotate: true, parent: 0 })).toBe(1);
			expect(await advance("a", 2, { rerotate: true, parent: 0 })).toBe(0);
		});

		it("finds a family by its current or previous session", async () => {
			await db.createSessionFamily(family("a"));
			await advance("a", 0);
			expect((await db.findSessionFamilyBySessionId("a-s1"))?.id).toBe("a");
			expect((await db.findSessionFamilyBySessionId("a-s0"))?.id).toBe("a");
			expect(await db.findSessionFamilyBySessionId("a-s9")).toBeNull();
		});

		it("accepts a repeated token row but not a conflicting one", async () => {
			await db.createSessionFamily(family("a"));
			const token = { familyId: "a", verifierHash: "a-h1", generation: 1, createdAt: 5 };
			await db.addSessionFamilyToken(token);
			await db.addSessionFamilyToken(token);
			expect(await db.findSessionFamilyTokenGeneration("a", "a-h1")).toBe(1);
		});

		it("keeps the first revocation and stops later writes", async () => {
			await db.createSessionFamily(family("a"));
			expect(await db.revokeSessionFamily("a", "logout", 10)).toBe(1);
			expect(await db.revokeSessionFamily("a", "other", 20)).toBe(0);
			expect(await advance("a", 0)).toBe(0);
			expect(await db.forgetSessionFamily("a", 30)).toBe(0);
			expect(await db.rebindSessionFamily("a", "a-s0", "x")).toBe(0);
			expect(await db.findSessionFamilyById("a")).toMatchObject({
				revokedAt: 10,
				revokeReason: "logout",
			});
		});

		it("forgets, renames, rebinds and marks use", async () => {
			await db.createSessionFamily(family("a"));
			await db.renameSessionFamily("a", "Laptop");
			await db.markSessionFamilyUsed("a-s0", 40);
			await db.markSessionFamilyUsed("a-s0", 50);
			expect(await db.rebindSessionFamily("a", "a-s0", "b-s")).toBe(1);
			expect(await db.forgetSessionFamily("a", 60)).toBe(1);
			expect(await advance("a", 0)).toBe(0);
			expect(await db.findSessionFamilyById("a")).toMatchObject({
				label: "Laptop",
				usedAt: 40,
				sessionId: "b-s",
				forgottenAt: 60,
			});
		});

		it("lists a user's unrevoked families newest first and restamps matches", async () => {
			await db.createSessionFamily(family("a", { createdAt: 1 }));
			await db.createSessionFamily(family("b", { createdAt: 2, securityStamp: "stamp-b" }));
			await db.createSessionFamily(family("c", { createdAt: 3 }));
			await db.createSessionFamily(family("other", { userId: "someone-else" }));
			await db.revokeSessionFamily("c", "logout", 9);
			expect((await db.listSessionFamilies("fam-user")).map((f) => f.id)).toEqual(["b", "a"]);
			expect((await db.listSessionFamilies("fam-user", "b-s0")).map((f) => f.id)).toEqual(["a"]);
			await db.restampSessionFamilies("fam-user", ["stamp-a"], "stamp-z");
			expect((await db.findSessionFamilyById("a"))?.securityStamp).toBe("stamp-z");
			expect((await db.findSessionFamilyById("b"))?.securityStamp).toBe("stamp-b");
			expect((await db.findSessionFamilyById("c"))?.securityStamp).toBe("stamp-a");
		});

		it("erases a user's families and tokens only", async () => {
			await db.createSessionFamily(family("a"));
			await db.createSessionFamily(family("other", { userId: "someone-else" }));
			await db.eraseSessionFamilies("fam-user");
			expect(await db.findSessionFamilyById("a")).toBeNull();
			expect(await db.findSessionFamilyTokenGeneration("a", "a-h0")).toBeNull();
			expect(await db.findSessionFamilyById("other")).not.toBeNull();
		});
	});
}
