/** Argument constraints and approvals apply to the arguments of the guarded call. */
import { describe, expect, it, vi } from "vitest";
import type { ToolApprovalRequiredError } from "../src/agent-tools/index.js";
import { guardTool, ToolDeniedError } from "../src/agent-tools/index.js";
import { createGate } from "../src/integrations/gate.js";
import { createHttpGuard } from "../src/integrations/http-guard.js";
import { tainted } from "../src/taint/labels.js";
import { makeTheAuth, newAgent } from "./hook-test-utils.js";

vi.setConfig({ testTimeout: 60_000 });

async function shellAgent() {
	const theauth = await makeTheAuth({});
	const agent = await newAgent(theauth, "bot", [
		{
			resource: "tool:shell",
			actions: ["execute"],
			constraints: { allowedArgPatterns: ["^ls( |$)"] },
		},
	]);
	return { theauth, agent };
}

describe("guardTool call arguments", () => {
	it("denies arguments that do not match the allowed patterns", async () => {
		const { theauth, agent } = await shellAgent();
		const ran: unknown[] = [];
		const shell = guardTool(
			theauth,
			{ agentId: agent.id },
			{ name: "shell", execute: async (a: { cmd: string }) => ran.push(a.cmd) },
		);
		await expect(shell.execute({ cmd: "rm -rf /" })).rejects.toBeInstanceOf(ToolDeniedError);
		await shell.execute({ cmd: "ls /tmp" });
		await shell.execute({ cmd: tainted("ls", ["untrusted_web"]) as unknown as string });
		expect(ran).toEqual(["ls /tmp", "ls"]);
	});

	it("checks a whole string argument against the patterns", async () => {
		const { theauth, agent } = await shellAgent();
		const ran: unknown[] = [];
		const shell = guardTool(
			theauth,
			{ agentId: agent.id },
			{ name: "shell", execute: async (cmd: string) => ran.push(cmd) },
		);
		await expect(shell.execute("rm -rf /")).rejects.toBeInstanceOf(ToolDeniedError);
		await shell.execute("ls");
		expect(ran).toEqual(["ls"]);
	});

	it("binds an approval to the arguments the approver saw", async () => {
		const theauth = await makeTheAuth({});
		const agent = await newAgent(theauth, "payer", [
			{ resource: "tool:refund", actions: ["execute"], constraints: { requireApproval: true } },
		]);
		const ran: number[] = [];
		let approvalId: string | undefined;
		const refund = guardTool(
			theauth,
			{ agentId: agent.id, approvalId: () => approvalId },
			{ name: "refund", execute: async (a: { amount: number }) => ran.push(a.amount) },
		);
		const error = await refund.execute({ amount: 10 }).catch((e: unknown) => e);
		const opened = (error as ToolApprovalRequiredError).approvalRequestId as string;
		expect((await theauth.approval.get(opened))?.arguments).toEqual({ amount: 10 });
		await theauth.approval.approve(opened, "user-1");
		approvalId = opened;
		await expect(refund.execute({ amount: 1_000_000 })).rejects.toBeInstanceOf(ToolDeniedError);
		await refund.execute({ amount: 10 });
		expect(ran).toEqual([10]);
	});
});

describe("argument patterns without arguments", () => {
	it("denies authorize and policy.evaluate when arguments are not supplied", async () => {
		const { theauth, agent } = await shellAgent();
		const call = { action: "execute", resource: "tool:shell" };
		const direct = await theauth.authorize(agent.id, call);
		expect(direct.allowed).toBe(false);
		expect(direct.code).toBe("argument_rejected");
		const policy = await theauth.policy.evaluate({ subject: { agentId: agent.id }, ...call });
		expect(policy.decision).toBe("deny");
	});

	it("still allows a call that declares it has no arguments", async () => {
		const { theauth, agent } = await shellAgent();
		const r = await theauth.authorize(agent.id, {
			action: "execute",
			resource: "tool:shell",
			arguments: {},
		});
		expect(r.allowed).toBe(true);
	});
});

describe("tool wrappers send every argument shape", () => {
	const shapes: Array<[unknown, Record<string, unknown>]> = [
		["rm -rf /", { input: "rm -rf /" }],
		[["rm"], { input: ["rm"] }],
		[undefined, {}],
		[{ cmd: "ls" }, { cmd: "ls" }],
	];

	it("createGate passes the arguments to authorize", async () => {
		const seen: unknown[] = [];
		const gate = createGate({
			agentId: "agent_1",
			authorize: async (_id, request) => {
				seen.push(request.arguments);
				return { allowed: true };
			},
		});
		for (const [input] of shapes) await gate.check("shell", input, undefined);
		expect(seen).toEqual(shapes.map(([, sent]) => sent));
	});

	it("createHttpGuard sends the arguments to the server", async () => {
		const seen: unknown[] = [];
		const guard = createHttpGuard({
			baseUrl: "http://auth.invalid",
			token: "t",
			fetch: (async (_url: unknown, init?: RequestInit) => {
				seen.push((JSON.parse(String(init?.body)) as { arguments?: unknown }).arguments);
				return Response.json({ data: { allowed: true } });
			}) as typeof fetch,
		});
		for (const [input] of shapes) await guard.check("shell", input);
		expect(seen).toEqual(shapes.map(([, sent]) => sent));
	});
});
