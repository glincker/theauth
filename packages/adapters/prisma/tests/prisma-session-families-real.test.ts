/**
 * The family suite against a real Prisma client. Skipped unless THEAUTH_PRISMA_REAL_DIR points at a
 * directory with a client generated from `src/schema.prisma` and an `index.cjs` that exports
 * `createClient()` for a database holding the tables and a user for each id the suite uses.
 */
import { createRequire } from "node:module";
import { join } from "node:path";
import { describe } from "vitest";
import { createPrismaAdapter } from "../src/adapter.js";
import { familySuite } from "./helpers/family-suite.js";

const dir = process.env.THEAUTH_PRISMA_REAL_DIR;

interface Wipe {
	theAuthSessionFamily: { deleteMany(args: object): Promise<unknown> };
	theAuthSessionFamilyToken: { deleteMany(args: object): Promise<unknown> };
}

describe.skipIf(!dir)("prisma adapter persistent sessions on a real client", () => {
	let client: Wipe | null = null;
	familySuite(async () => {
		client ??= createRequire(join(dir as string, "x.js"))("./index.cjs").createClient() as Wipe;
		await client.theAuthSessionFamilyToken.deleteMany({});
		await client.theAuthSessionFamily.deleteMany({});
		return createPrismaAdapter(client as never);
	});
});
