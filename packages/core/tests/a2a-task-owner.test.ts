/** A2A tasks are readable and cancelable only by the caller that created them. */
import { describe, expect, it, vi } from "vitest";
import { createA2AServer } from "../src/a2a/server.js";
import type { A2AServerConfig, A2AStreamEvent, A2ATask } from "../src/a2a/types.js";
import { A2A_ERROR_CODES, A2A_METHODS } from "../src/a2a/types.js";

const now = new Date().toISOString();
const task = (id: string, extra: Partial<A2ATask> = {}): A2ATask => ({
	id,
	contextId: "c",
	status: { code: "working" },
	createdAt: now,
	updatedAt: now,
	...extra,
});

function setup(extra: Partial<A2AServerConfig> = {}) {
	const onMessage = vi.fn(async () => task("t1", { metadata: { kind: "demo" } }));
	const server = createA2AServer({
		agentCard: {
			id: "a",
			name: "a",
			description: "a",
			version: "1",
			protocolVersion: "0.3",
			url: "https://a.example.com",
			skills: [],
		},
		handler: { onMessage },
		authenticate: async (req) => req.headers.get("x-caller"),
		...extra,
	});
	async function call(caller: string, method: string, params: unknown) {
		const res = await server.handleRequest(
			new Request("https://a.example.com/a2a", {
				method: "POST",
				headers: { "x-caller": caller },
				body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
			}),
		);
		return (await res.json()) as { result?: A2ATask; error?: { code: number } };
	}
	const send = (caller: string, referenceTaskIds?: string[]) =>
		call(caller, A2A_METHODS.SEND_MESSAGE, {
			message: {
				id: "m",
				role: "user",
				parts: [{ type: "text", text: "hi" }],
				createdAt: now,
				...(referenceTaskIds ? { referenceTaskIds } : {}),
			},
		});
	return { server, call, send, onMessage };
}

const NOT_FOUND = A2A_ERROR_CODES.TASK_NOT_FOUND;

const working = (taskId: string): A2AStreamEvent => ({
	type: "statusUpdate",
	event: {
		taskId,
		contextId: "c",
		newState: "working",
		newStatus: { code: "working" },
		timestamp: now,
	},
});

describe("a2a task ownership", () => {
	it("answers another caller as if the task did not exist", async () => {
		const { call, send, server } = setup();
		await send("alice");
		expect((await call("bob", A2A_METHODS.GET_TASK, { id: "t1" })).error?.code).toBe(NOT_FOUND);
		expect((await call("bob", A2A_METHODS.CANCEL_TASK, { id: "t1" })).error?.code).toBe(NOT_FOUND);
		expect((await server.taskStore.get("t1"))?.status.code).toBe("working");
	});

	it("serves the creator, without exposing the owner record", async () => {
		const { call, send } = setup();
		const sent = await send("alice");
		expect(sent.result?.metadata).toEqual({ kind: "demo" });
		const got = await call("alice", A2A_METHODS.GET_TASK, { id: "t1" });
		expect(got.result?.metadata).toEqual({ kind: "demo" });
		const canceled = await call("alice", A2A_METHODS.CANCEL_TASK, { id: "t1" });
		expect(canceled.result?.status.code).toBe("canceled");
		expect(canceled.result?.metadata).toEqual({ kind: "demo" });
		expect((await call("bob", A2A_METHODS.GET_TASK, { id: "t1" })).error?.code).toBe(NOT_FOUND);
	});

	it("does not let another caller replace or reference the task", async () => {
		const { call, send, onMessage } = setup();
		await send("alice");
		expect((await send("bob")).error?.code).toBe(NOT_FOUND);
		onMessage.mockClear();
		expect((await send("bob", ["t1"])).error?.code).toBe(NOT_FOUND);
		expect(onMessage).not.toHaveBeenCalled();
		expect((await call("alice", A2A_METHODS.GET_TASK, { id: "t1" })).result?.id).toBe("t1");
	});

	it("refuses a stored task with no owner, and authorizeTask replaces the rule", async () => {
		const strict = setup();
		await strict.server.taskStore.set("old", task("old"));
		expect((await strict.call("alice", A2A_METHODS.GET_TASK, { id: "old" })).error?.code).toBe(
			NOT_FOUND,
		);
		const shared = setup({ authorizeTask: ({ agentId }) => agentId === "bob" });
		await shared.server.taskStore.set("old", task("old"));
		expect((await shared.call("bob", A2A_METHODS.GET_TASK, { id: "old" })).result?.id).toBe("old");
		expect((await shared.call("eve", A2A_METHODS.GET_TASK, { id: "old" })).error?.code).toBe(
			NOT_FOUND,
		);
	});
});

describe("a2a task ownership for handler writes", () => {
	const message = {
		message: {
			id: "m",
			role: "user",
			parts: [{ type: "text", text: "hi" }],
			createdAt: now,
		},
	};

	function persisting(id: string) {
		const seen: Array<string | null | undefined> = [];
		const world = setup({
			handler: {
				onMessage: async (_message, _config, context) => {
					seen.push(context?.agentId);
					await context?.taskStore.set(id, task(id));
					return task(id);
				},
				onMessageStream: async function* (_message, _config, context) {
					seen.push(context?.agentId);
					yield working(id);
					await context?.taskStore.set(id, task(id));
					const stored = await context?.taskStore.get(id);
					if (stored) yield { type: "task", task: stored } as const;
				},
				onCancel: async (taskId, context) => {
					seen.push(context?.agentId);
					return task(taskId, { status: { code: "canceled" } });
				},
			},
		});
		const stream = async (caller: string) => {
			const res = await world.server.handleRequest(
				new Request("https://a.example.com/a2a", {
					method: "POST",
					headers: { "x-caller": caller },
					body: JSON.stringify({
						jsonrpc: "2.0",
						id: 1,
						method: A2A_METHODS.SEND_STREAMING_MESSAGE,
						params: message,
					}),
				}),
			);
			return res.text();
		};
		return { ...world, stream, seen };
	}

	it("lets the handler store a new task for its caller and passes the caller", async () => {
		const { send, call, seen } = persisting("p1");
		expect((await send("alice")).result?.id).toBe("p1");
		expect((await call("alice", A2A_METHODS.CANCEL_TASK, { id: "p1" })).result?.id).toBe("p1");
		expect((await call("bob", A2A_METHODS.GET_TASK, { id: "p1" })).error?.code).toBe(NOT_FOUND);
		expect(seen).toEqual(["alice", "alice"]);
	});

	it("records the owner of a streamed task and keeps it out of events", async () => {
		const { stream, call, seen } = persisting("s1");
		const body = await stream("alice");
		expect(body).toContain('"type":"task"');
		expect(body).not.toContain("theauth:owner");
		expect((await call("alice", A2A_METHODS.GET_TASK, { id: "s1" })).result?.id).toBe("s1");
		expect((await call("bob", A2A_METHODS.GET_TASK, { id: "s1" })).error?.code).toBe(NOT_FOUND);
		expect(seen).toEqual(["alice"]);
	});

	it("refuses a handler write to another caller's task or an ownerless one", async () => {
		const { send, stream, call, server } = persisting("p1");
		await send("alice");
		const before = await server.taskStore.get("p1");
		expect((await send("bob")).error?.code).toBe(NOT_FOUND);
		expect(await stream("bob")).toContain(String(NOT_FOUND));
		expect(await server.taskStore.get("p1")).toBe(before);

		const legacy = persisting("old");
		await legacy.server.taskStore.set("old", task("old"));
		expect((await legacy.send("alice")).error?.code).toBe(NOT_FOUND);
		expect((await call("alice", A2A_METHODS.GET_TASK, { id: "old" })).error?.code).toBe(NOT_FOUND);
	});

	it("keeps the owner on a background write through server.taskStore", async () => {
		const { send, call, server } = persisting("b1");
		await send("alice");
		await server.taskStore.set("b1", task("b1", { metadata: { "theauth:owner": "bob" } }));
		expect((await call("alice", A2A_METHODS.GET_TASK, { id: "b1" })).result?.id).toBe("b1");
		expect((await call("bob", A2A_METHODS.GET_TASK, { id: "b1" })).error?.code).toBe(NOT_FOUND);
	});
});

describe("a2a handler calls", () => {
	const params = {
		message: { id: "m", role: "user", parts: [{ type: "text", text: "hi" }], createdAt: now },
	};

	class Handler {
		finalized = false;
		readonly id = "c1";
		async onMessage() {
			return task(this.id);
		}
		async onCancel() {
			return task(this.id, { status: { code: "canceled" } });
		}
		async *onMessageStream() {
			try {
				for (;;) {
					await new Promise((resolve) => setTimeout(resolve, 1));
					yield working(this.id);
				}
			} finally {
				this.finalized = true;
			}
		}
	}

	it("calls class handlers as methods", async () => {
		const { send, call } = setup({ handler: new Handler() });
		await send("alice");
		const canceled = await call("alice", A2A_METHODS.CANCEL_TASK, { id: "c1" });
		expect(canceled.result?.status.code).toBe("canceled");
	});

	it("runs the stream's finally block when the client disconnects", async () => {
		const handler = new Handler();
		const { server } = setup({ handler });
		const res = await server.handleRequest(
			new Request("https://a.example.com/a2a", {
				method: "POST",
				headers: { "x-caller": "alice" },
				body: JSON.stringify({
					jsonrpc: "2.0",
					id: 1,
					method: A2A_METHODS.SEND_STREAMING_MESSAGE,
					params,
				}),
			}),
		);
		const reader = res.body?.getReader();
		const first = await reader?.read();
		expect(new TextDecoder().decode(first?.value)).toContain('"taskId":"c1"');
		await reader?.cancel();
		await vi.waitFor(() => expect(handler.finalized).toBe(true));
	});
});
