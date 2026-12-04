/** Adding an existing user to an organization over HTTP needs the host's approval. */
import { describe, expect, it } from "vitest";
import type { OrgConfig } from "../src/auth/organization.js";
import { createOrgModule } from "../src/auth/organization.js";
import { sessionFixture } from "./session-fixture.js";

async function setup(config: OrgConfig = {}) {
	const fx = await sessionFixture(["owner", "stranger"]);
	const org = createOrgModule(config, fx.db, fx.sessions);
	const { id } = await org.create({ name: "Acme", slug: "acme", ownerId: "owner" });
	const { token } = await fx.sessions.create("owner");
	const add = () =>
		org.handleRequest(
			new Request(`https://app.example.com/auth/org/${id}/members`, {
				method: "POST",
				headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
				body: JSON.stringify({ userId: "stranger", role: "member" }),
			}),
		);
	return { org, id, add };
}

describe("member attach over HTTP", () => {
	it("is refused without a host hook", async () => {
		const t = await setup();
		expect((await t.add())?.status).toBe(403);
		expect(await t.org.getMember(t.id, "stranger")).toBeNull();
	});

	it("is refused when the hook does not approve", async () => {
		const t = await setup({ authorizeMemberAttach: () => false });
		expect((await t.add())?.status).toBe(403);
		expect(await t.org.getMember(t.id, "stranger")).toBeNull();
	});

	it("goes through when the hook approves, with the request it was asked about", async () => {
		const seen: unknown[] = [];
		const t = await setup({
			authorizeMemberAttach: async (input) => {
				seen.push(input);
				return true;
			},
		});
		expect((await t.add())?.status).toBe(201);
		expect(seen).toEqual([{ orgId: t.id, userId: "stranger", role: "member", actorId: "owner" }]);
	});

	it("leaves the server side call alone", async () => {
		const t = await setup();
		await expect(t.org.addMember(t.id, "stranger", "member")).resolves.toBeDefined();
	});
});
