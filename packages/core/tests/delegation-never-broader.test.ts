/** A delegate is never allowed a call its delegator is not allowed. */
import { describe, expect, it, vi } from "vitest";
import { narrowConstraints } from "../src/delegation/constraints.js";
import type { Permission } from "../src/types.js";
import { delegateTo, makeTheAuth, newAgent } from "./hook-test-utils.js";

vi.setConfig({ testTimeout: 60_000 });

async function delegated(parentPerms: Permission[], requested: Permission[]) {
	const theauth = await makeTheAuth({});
	const parent = await newAgent(theauth, "parent", parentPerms);
	const child = await newAgent(theauth, "child", []);
	const chain = await delegateTo(theauth, parent.id, child.id, requested);
	return { theauth, parent, child, chain };
}

describe("delegated argument patterns", () => {
	const patterns = ["^/srv/data/", "^[^.]*$"];

	it("keeps every parent pattern when the child names only some", () => {
		const out = narrowConstraints(
			{ allowedArgPatterns: patterns },
			{ allowedArgPatterns: ["^/srv/data/"] },
		);
		expect(out?.allowedArgPatterns).toEqual(patterns);
	});

	it("adds the child's extra patterns to the parent's", () => {
		const out = narrowConstraints({ allowedArgPatterns: ["^a"] }, { allowedArgPatterns: ["b$"] });
		expect(out?.allowedArgPatterns).toEqual(["^a", "b$"]);
	});

	it("denies the delegate an argument the delegator may not pass", async () => {
		const { theauth, parent, child } = await delegated(
			[{ resource: "tool:fs", actions: ["read"], constraints: { allowedArgPatterns: patterns } }],
			[
				{
					resource: "tool:fs",
					actions: ["read"],
					constraints: { allowedArgPatterns: ["^/srv/data/"] },
				},
			],
		);
		const call = {
			action: "read",
			resource: "tool:fs",
			arguments: { path: "/srv/data/../../etc/shadow" },
		};
		expect((await theauth.authorize(parent.id, call)).allowed).toBe(false);
		expect((await theauth.authorize(child.id, call)).allowed).toBe(false);
	});
});

describe("delegated constraints from overlapping parent rules", () => {
	it("keeps requireApproval when a narrower free rule comes first", async () => {
		const { theauth, child } = await delegated(
			[
				{ resource: "db:staging", actions: ["write"] },
				{ resource: "db:*", actions: ["write"], constraints: { requireApproval: true } },
			],
			[{ resource: "db:*", actions: ["write"] }],
		);
		const r = await theauth.authorize(child.id, { action: "write", resource: "db:prod" });
		expect(r.allowed).toBe(false);
	});

	it("keeps the ip allowlist when a narrower free rule comes first", async () => {
		const { theauth, child } = await delegated(
			[
				{ resource: "files:public", actions: ["read"] },
				{ resource: "files:*", actions: ["read"], constraints: { ipAllowlist: ["10.0.0.0/8"] } },
			],
			[{ resource: "files:*", actions: ["read"] }],
		);
		const r = await theauth.authorize(child.id, {
			action: "read",
			resource: "files:secret",
			context: { ip: "203.0.113.9" },
		});
		expect(r.allowed).toBe(false);
	});

	it("applies all overlapping constraints together", async () => {
		const window = { start: "09:00", end: "17:00" };
		const { chain } = await delegated(
			[
				{ resource: "db:a", actions: ["write"], constraints: { maxCallsPerHour: 5 } },
				{
					resource: "db:*",
					actions: ["write"],
					constraints: { maxCallsPerHour: 50, timeWindow: window },
				},
			],
			[{ resource: "db:*", actions: ["write"] }],
		);
		expect(chain.permissions[0]?.constraints).toEqual({ maxCallsPerHour: 5, timeWindow: window });
	});

	it("applies constraints of every action to a delegated wildcard action", async () => {
		const { chain } = await delegated(
			[
				{ resource: "db:x", actions: ["delete"], constraints: { requireApproval: true } },
				{ resource: "db:*", actions: ["*"] },
			],
			[{ resource: "db:*", actions: ["*"] }],
		);
		expect(chain.permissions[0]?.constraints).toEqual({ requireApproval: true });
	});
});
