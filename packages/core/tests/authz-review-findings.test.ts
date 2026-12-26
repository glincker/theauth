/** Approval, delegation, offline bundle and audit rules that must hold together. */
import { eq } from "drizzle-orm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createApprovalModule } from "../src/approval/approval.js";
import { consumeApproval, hashApprovalAction } from "../src/approval/consume.js";
import { auditLogs } from "../src/db/schema.js";
import { narrowConstraints } from "../src/delegation/constraints.js";
import { evaluateDeviceBundle, signDeviceBundle } from "../src/device/bundle.js";
import type { Permission, PermissionConstraints } from "../src/types.js";
import { bundleKey } from "./device-helpers.js";
import { delegateTo, makeTheAuth, newAgent } from "./hook-test-utils.js";

vi.setConfig({ testTimeout: 60_000 });
afterEach(() => vi.unstubAllGlobals());

const call = { action: "write", resource: "db:prod" };
const rule = (constraints: PermissionConstraints, extra?: Partial<Permission>): Permission => ({
	resource: "db:prod",
	actions: ["write"],
	constraints,
	...extra,
});

describe("spending an approval in policy.evaluate", () => {
	it.each([
		["ip allowlist", { ipAllowlist: ["10.0.0.1"] }],
		["time window", { timeWindow: { start: "24:00", end: "24:00" } }],
	])("still applies the %s", async (_name, extra) => {
		const theauth = await makeTheAuth({});
		const agent = await newAgent(theauth, "a", [rule({ requireApproval: true, ...extra })]);
		const approval = createApprovalModule({}, theauth.db);
		const req = await approval.request({ agentId: agent.id, userId: "user-1", ...call });
		await approval.approve(req.id, "human");
		const result = await theauth.policy.evaluate({
			subject: { agentId: agent.id },
			...call,
			approvalId: req.id,
			context: { ip: "192.0.2.9" },
		});
		expect(result.allowed).toBe(false);
		expect(result.decision).toBe("deny");
	});
});

describe("delegating a relation rule with constraints", () => {
	const gated = rule({ requireApproval: true }, { relation: "viewer" });

	it("is refused when a free rule would cover the request", async () => {
		const theauth = await makeTheAuth({});
		const parent = await newAgent(theauth, "p", [gated, { ...call, actions: ["write"] }]);
		const child = await newAgent(theauth, "c", []);
		await expect(
			delegateTo(theauth, parent.id, child.id, [{ resource: "db:prod", actions: ["write"] }]),
		).rejects.toMatchObject({ code: "DELEGATION_PERMISSION_SUBSET" });
	});

	it("treats empty constraints as none", async () => {
		const theauth = await makeTheAuth({});
		const parent = await newAgent(theauth, "p", [
			rule({}, { relation: "viewer" }),
			{ resource: "db:prod", actions: ["write"] },
		]);
		const child = await newAgent(theauth, "c", []);
		await delegateTo(theauth, parent.id, child.id, [{ resource: "db:prod", actions: ["write"] }]);
		expect((await theauth.authorize(child.id, call)).allowed).toBe(true);
		expect((await theauth.authorize(parent.id, call)).allowed).toBe(true);
	});
});

describe("approval hash", () => {
	it.each(["approvalId", "inputProvenance", "theauthX"])("covers the %s argument", async (key) => {
		const a = await hashApprovalAction("write", "db:prod", { [key]: "1" });
		const b = await hashApprovalAction("write", "db:prod", { [key]: "2" });
		expect(a).not.toBe(b);
	});

	it.each([
		["Map", new Map([["a", 1]])],
		["Set", new Set([1])],
		[
			"class instance",
			new (class Box {
				v = 1;
			})(),
		],
	])("rejects a %s", async (_name, value) => {
		await expect(hashApprovalAction("write", "db:prod", { value })).rejects.toThrow(TypeError);
	});

	it("does not spend an approval on different reserved-name arguments", async () => {
		const theauth = await makeTheAuth({});
		const agent = await newAgent(theauth, "a", [rule({ requireApproval: true })]);
		const approval = createApprovalModule({}, theauth.db);
		const req = await approval.request({
			agentId: agent.id,
			userId: "user-1",
			...call,
			arguments: { approvalId: "one" },
		});
		await approval.approve(req.id, "human");
		const spent = await consumeApproval(theauth.db, {
			approvalId: req.id,
			agentId: agent.id,
			...call,
			arguments: { approvalId: "two" },
		});
		expect(spent).toEqual({ ok: false, code: "APPROVAL_ARGUMENTS_MISMATCH" });
	});
});

describe("offline bundle with a constrained relation rule", () => {
	it("blocks a later free rule", async () => {
		const bundle = await signDeviceBundle({
			signing: await bundleKey(),
			issuer: "theauth",
			deviceId: "d",
			ownerId: "u",
			groups: [],
			ttlSeconds: 60,
			permissions: [
				rule({ maxCallsPerHour: 1 }, { relation: "viewer" }),
				{ resource: "db:*", actions: ["write"] },
			],
		});
		expect(evaluateDeviceBundle(bundle.claims, call).allowed).toBe(false);
	});
});

describe("argument values", () => {
	const secret = "hunter2-value";
	const args = { path: secret, password: secret, big: "x".repeat(20_000) };

	it("stay out of denial reasons and audit rows", async () => {
		const theauth = await makeTheAuth({});
		const agent = await newAgent(theauth, "a", [rule({ allowedArgPatterns: ["^ok"] })]);
		const legacy = await theauth.authorize(agent.id, { ...call, arguments: { path: secret } });
		const policy = await theauth.policy.evaluate({
			subject: { agentId: agent.id },
			...call,
			context: { arguments: { path: secret } },
		});
		expect(legacy.reason).not.toContain(secret);
		expect(policy.reason).not.toContain(secret);
		await theauth.authorize(agent.id, { ...call, arguments: args });
		await theauth.policy.evaluate({
			subject: { agentId: agent.id },
			...call,
			context: { arguments: { password: secret } },
		});
		await new Promise((r) => setTimeout(r, 100));
		const rows = await theauth.db.select().from(auditLogs).where(eq(auditLogs.agentId, agent.id));
		const stored = rows.map((r) => JSON.stringify(r.parameters ?? {}));
		expect(stored.join("")).not.toContain(`"password":"${secret}"`);
		expect(Math.max(...stored.map((s) => s.length))).toBeLessThan(10_000);
	});

	it("are redacted in the approval webhook", async () => {
		const send = vi.fn(async (_url: string, _init: { body: string }) => new Response());
		vi.stubGlobal("fetch", send);
		const theauth = await makeTheAuth({});
		const agent = await newAgent(theauth, "a", []);
		const approval = createApprovalModule({ webhookUrl: "https://hooks.invalid" }, theauth.db);
		await approval.request({
			agentId: agent.id,
			userId: "user-1",
			...call,
			arguments: { password: secret, id: "row-7" },
		});
		const body = send.mock.calls[0]?.[1].body ?? "";
		expect(body).toContain("row-7");
		expect(body).not.toContain(secret);
	});
});

describe("delegated ip allowlist", () => {
	it.each([
		[["10.0.0.0/8"], ["10.1.0.0/16"], ["10.1.0.0/16"]],
		[["10.1.0.0/16"], ["10.0.0.0/8"], ["10.1.0.0/16"]],
		[["10.0.0.0/8"], ["10.2.3.4"], ["10.2.3.4"]],
		[["10.0.0.0/8"], ["192.0.2.1"], ["0.0.0.0/33"]],
	])("keeps the narrower of %s and %s", (parent, child, expected) => {
		expect(narrowConstraints({ ipAllowlist: parent }, { ipAllowlist: child })?.ipAllowlist).toEqual(
			expected,
		);
	});
});
