/** SCIM requests are refused when no bearer token is configured. */
import { describe, expect, it } from "vitest";
import { createScimModule } from "../src/auth/scim.js";
import { createDatabase } from "../src/db/database.js";
import { createTables } from "../src/db/migrations.js";

async function status(bearerToken: string | undefined, authorization?: string) {
	const db = await createDatabase({ provider: "sqlite", url: ":memory:" });
	await createTables(db, "sqlite");
	const scim = createScimModule({ bearerToken: bearerToken as string }, db);
	const res = await scim.handleRequest(
		new Request("https://x.test/scim/v2/Users", {
			headers: authorization === undefined ? {} : { Authorization: authorization },
		}),
	);
	return res?.status;
}

describe("scim bearer token", () => {
	it("refuses every request when the configured token is unset or blank", async () => {
		expect(await status(undefined, "Bearer")).toBe(401);
		expect(await status("", "Bearer  x")).toBe(401);
		expect(await status("  ", "Bearer    ")).toBe(401);
		expect(await status(undefined, "Bearer undefined")).toBe(401);
	});

	it("accepts only the configured token", async () => {
		expect(await status("scim-secret", "Bearer scim-secret")).toBe(200);
		expect(await status("scim-secret", "Bearer other")).toBe(401);
		expect(await status("scim-secret")).toBe(401);
	});
});
