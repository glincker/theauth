import { describe, expect, it } from "vitest";
import { createPrismaAdapter } from "../src/adapter.js";
import { fakeFamilyClient } from "./helpers/fake-families.js";
import { family, familySuite } from "./helpers/family-suite.js";

const adapterFor = (client: unknown) => createPrismaAdapter(client as never);

describe("prisma adapter persistent sessions", () => {
	familySuite(async () => adapterFor(fakeFamilyClient()));

	it("says what to do when the client has no family models", async () => {
		const db = adapterFor({ theAuthUser: { delete: async () => ({}) } });
		await expect(db.findSessionFamilyById("a")).rejects.toThrow(/theAuthSessionFamily.*generate/s);
		await expect(db.deleteUser("u")).resolves.toBeUndefined();
	});

	it("erases remembered devices with the user", async () => {
		const client = fakeFamilyClient();
		const db = adapterFor(client);
		await db.createSessionFamily(family("a"));
		await db.deleteUser("fam-user");
		expect(client.theAuthSessionFamily.rows).toEqual([]);
		expect(client.theAuthSessionFamilyToken.rows).toEqual([]);
	});

	it("still deletes the user when the family tables were never created", async () => {
		const missing = async () => {
			throw Object.assign(new Error("no table"), { code: "P2021" });
		};
		const client = fakeFamilyClient();
		client.theAuthSessionFamily.findMany = missing;
		await expect(adapterFor(client).deleteUser("u")).resolves.toBeUndefined();
	});
});
