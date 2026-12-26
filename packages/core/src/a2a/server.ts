/** A2A JSON-RPC server for TheAuth. */

import type {
	A2AAuditEvent,
	A2AJsonRpcError,
	A2AJsonRpcResponse,
	A2AServerConfig,
	A2AStreamEvent,
	A2ATask,
	A2ATaskContext,
	A2ATaskStore,
} from "./types.js";
import {
	A2A_ERROR_CODES,
	A2A_JSONRPC_VERSION,
	A2A_METHODS,
	A2A_WELL_KNOWN_PATH,
	A2ACancelTaskParamsSchema,
	A2AGetTaskParamsSchema,
	A2AJsonRpcRequestSchema,
	A2ASendMessageParamsSchema,
} from "./types.js";

// In-memory task store (default)

function createInMemoryTaskStore(): A2ATaskStore {
	const tasks = new Map<string, A2ATask>();
	return {
		async get(taskId: string) {
			return tasks.get(taskId);
		},
		async set(taskId: string, task: A2ATask) {
			tasks.set(taskId, task);
		},
		async delete(taskId: string) {
			return tasks.delete(taskId);
		},
	};
}

/** Metadata key that records which caller created a stored task. Never sent to callers. */
const TASK_OWNER_KEY = "theauth:owner";

function ownerOf(task: A2ATask): string | null {
	const owner = task.metadata?.[TASK_OWNER_KEY];
	return typeof owner === "string" ? owner : null;
}

/** The task as callers see it, without the owner record. */
function withoutOwner(task: A2ATask): A2ATask {
	if (!task.metadata || !(TASK_OWNER_KEY in task.metadata)) return task;
	const { [TASK_OWNER_KEY]: _owner, ...metadata } = task.metadata;
	const { metadata: _all, ...rest } = task;
	return Object.keys(metadata).length > 0 ? { ...rest, metadata } : rest;
}

function withOwner(task: A2ATask, owner: string | null): A2ATask {
	const clean = withoutOwner(task);
	if (owner === null) return clean;
	return { ...clean, metadata: { ...clean.metadata, [TASK_OWNER_KEY]: owner } };
}

class TaskRefused extends Error {
	constructor(readonly taskId: string) {
		super(`Task ${taskId} not found`);
	}
}

function publicEvent(event: A2AStreamEvent): A2AStreamEvent {
	return event.type === "task" ? { ...event, task: withoutOwner(event.task) } : event;
}

function jsonRpcError(id: string | number | null, error: A2AJsonRpcError): Response {
	const body: A2AJsonRpcResponse = {
		jsonrpc: A2A_JSONRPC_VERSION,
		id: id ?? 0,
		error,
	};
	return new Response(JSON.stringify(body), {
		status: 200, // JSON-RPC always returns 200
		headers: { "Content-Type": "application/json" },
	});
}

function jsonRpcSuccess(id: string | number, result: unknown): Response {
	const body: A2AJsonRpcResponse = {
		jsonrpc: A2A_JSONRPC_VERSION,
		id,
		result,
	};
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: { "Content-Type": "application/json" },
	});
}

export interface A2AServer {
	/** Handle an incoming HTTP request (JSON-RPC or agent card discovery) */
	handleRequest: (request: Request) => Promise<Response>;
	/**
	 * The task store for background updates: a stored owner is kept, and no caller check is made.
	 * Inside a handler use `context.taskStore`.
	 */
	taskStore: A2ATaskStore;
}

/**
 * Create an A2A-compliant JSON-RPC server.
 *
 * @example
 * ```typescript
 * const server = createA2AServer({
 *   agentCard: myCard,
 *   handler: {
 *     onMessage: async (msg) => ({ id: '...', contextId: '...', status: { code: 'completed' }, ... }),
 *   },
 *   authenticate: async (req) => verifyToken(req),
 * });
 *
 * // In your HTTP framework:
 * app.all('/a2a', (req) => server.handleRequest(req));
 * ```
 */
export function createA2AServer(config: A2AServerConfig): A2AServer {
	const taskStore = config.taskStore ?? createInMemoryTaskStore();

	/** For background updates: a stored owner is kept, whatever the new task says. */
	const serverStore: A2ATaskStore = {
		get: (taskId) => taskStore.get(taskId),
		async set(taskId, task) {
			const existing = await taskStore.get(taskId);
			const owner = (existing ? ownerOf(existing) : null) ?? ownerOf(task);
			await taskStore.set(taskId, withOwner(task, owner));
		},
		delete: (taskId) => taskStore.delete(taskId),
	};

	/** What a handler gets: the caller, and a store that can only change that caller's tasks. */
	function contextFor(agentId: string | null): A2ATaskContext {
		/** The stored task, or a refusal when this caller may not change it. */
		async function writable(taskId: string): Promise<A2ATask | undefined> {
			const existing = await taskStore.get(taskId);
			if (existing && !(await mayAccess(existing, agentId))) throw new TaskRefused(taskId);
			return existing;
		}
		return {
			agentId,
			taskStore: {
				async get(taskId) {
					const task = await taskStore.get(taskId);
					return task && (await mayAccess(task, agentId)) ? task : undefined;
				},
				async set(taskId, task) {
					const existing = await writable(taskId);
					// A stored task never changes owner, and an ownerless one is never adopted.
					const owner = existing ? ownerOf(existing) : agentId;
					await taskStore.set(taskId, withOwner(task, owner));
				},
				async delete(taskId) {
					await writable(taskId);
					return taskStore.delete(taskId);
				},
			},
		};
	}

	async function audit(event: Omit<A2AAuditEvent, "timestamp">): Promise<void> {
		if (config.onAudit) {
			await config.onAudit({
				...event,
				timestamp: new Date().toISOString(),
			});
		}
	}

	async function authenticate(
		request: Request,
	): Promise<{ agentId: string | null; error: Response | null }> {
		if (!config.authenticate) {
			return { agentId: null, error: null };
		}

		const agentId = await config.authenticate(request);
		if (agentId === null) {
			return {
				agentId: null,
				error: jsonRpcError(0, {
					code: A2A_ERROR_CODES.AUTHENTICATION_REQUIRED,
					message: "Authentication required",
				}),
			};
		}

		return { agentId, error: null };
	}

	async function mayAccess(task: A2ATask, agentId: string | null): Promise<boolean> {
		// Without `authenticate` there are no callers to tell apart.
		if (!config.authenticate) return true;
		if (agentId === null) return false;
		if (config.authorizeTask) {
			return (await config.authorizeTask({ agentId, task: withoutOwner(task) })) === true;
		}
		return ownerOf(task) === agentId;
	}

	/** A stored task the caller may use. Someone else's task reads as missing, so ids are not confirmed. */
	async function loadTask(taskId: string, agentId: string | null): Promise<A2ATask | undefined> {
		const task = await taskStore.get(taskId);
		return task && (await mayAccess(task, agentId)) ? task : undefined;
	}

	/** The first referenced task that exists but is not the caller's, if any. */
	async function foreignReference(
		ids: string[] | undefined,
		agentId: string | null,
	): Promise<string | undefined> {
		for (const id of ids ?? []) {
			const task = await taskStore.get(id);
			if (task && !(await mayAccess(task, agentId))) return id;
		}
		return undefined;
	}

	async function refuseTask(
		id: string | number,
		method: string,
		agentId: string | null,
		taskId: string,
	): Promise<Response> {
		await audit({ method, agentId, taskId, success: false, error: "Task not found" });
		return jsonRpcError(id, {
			code: A2A_ERROR_CODES.TASK_NOT_FOUND,
			message: `Task ${taskId} not found`,
		});
	}

	async function handleSendMessage(
		id: string | number,
		params: unknown,
		agentId: string | null,
	): Promise<Response> {
		const parsed = A2ASendMessageParamsSchema.safeParse(params);
		if (!parsed.success) {
			await audit({
				method: A2A_METHODS.SEND_MESSAGE,
				agentId,
				success: false,
				error: "Invalid params",
			});
			return jsonRpcError(id, {
				code: A2A_ERROR_CODES.INVALID_PARAMS,
				message: `Invalid params: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
			});
		}

		try {
			const foreign = await foreignReference(parsed.data.message.referenceTaskIds, agentId);
			if (foreign !== undefined) {
				return refuseTask(id, A2A_METHODS.SEND_MESSAGE, agentId, foreign);
			}
			const task = await config.handler.onMessage(
				parsed.data.message,
				parsed.data.configuration,
				contextFor(agentId),
			);

			// A handler may continue an existing task. It keeps its owner and stays closed to others.
			const existing = await taskStore.get(task.id);
			if (existing && !(await mayAccess(existing, agentId))) {
				return refuseTask(id, A2A_METHODS.SEND_MESSAGE, agentId, task.id);
			}
			await taskStore.set(task.id, withOwner(task, existing ? ownerOf(existing) : agentId));
			await audit({
				method: A2A_METHODS.SEND_MESSAGE,
				agentId,
				taskId: task.id,
				success: true,
			});

			return jsonRpcSuccess(id, withoutOwner(task));
		} catch (err) {
			if (err instanceof TaskRefused) {
				return refuseTask(id, A2A_METHODS.SEND_MESSAGE, agentId, err.taskId);
			}
			const message = err instanceof Error ? err.message : "Internal error";
			await audit({
				method: A2A_METHODS.SEND_MESSAGE,
				agentId,
				success: false,
				error: message,
			});
			return jsonRpcError(id, {
				code: A2A_ERROR_CODES.INTERNAL_ERROR,
				message,
			});
		}
	}

	async function handleGetTask(
		id: string | number,
		params: unknown,
		agentId: string | null,
	): Promise<Response> {
		const parsed = A2AGetTaskParamsSchema.safeParse(params);
		if (!parsed.success) {
			return jsonRpcError(id, {
				code: A2A_ERROR_CODES.INVALID_PARAMS,
				message: "Invalid params: id is required",
			});
		}

		const task = await loadTask(parsed.data.id, agentId);
		if (!task) return refuseTask(id, A2A_METHODS.GET_TASK, agentId, parsed.data.id);

		// Trim history if historyLength specified
		let result = task;
		if (parsed.data.historyLength !== undefined && task.history) {
			const len = parsed.data.historyLength;
			result = {
				...task,
				history: len === 0 ? [] : task.history.slice(-len),
			};
		}

		await audit({
			method: A2A_METHODS.GET_TASK,
			agentId,
			taskId: task.id,
			success: true,
		});

		return jsonRpcSuccess(id, withoutOwner(result));
	}

	async function handleCancelTask(
		id: string | number,
		params: unknown,
		agentId: string | null,
	): Promise<Response> {
		const parsed = A2ACancelTaskParamsSchema.safeParse(params);
		if (!parsed.success) {
			return jsonRpcError(id, {
				code: A2A_ERROR_CODES.INVALID_PARAMS,
				message: "Invalid params: id is required",
			});
		}

		const existing = await loadTask(parsed.data.id, agentId);
		if (!existing) return refuseTask(id, A2A_METHODS.CANCEL_TASK, agentId, parsed.data.id);

		// Already in a terminal state
		if (
			existing.status.code === "completed" ||
			existing.status.code === "failed" ||
			existing.status.code === "canceled"
		) {
			await audit({
				method: A2A_METHODS.CANCEL_TASK,
				agentId,
				taskId: existing.id,
				success: false,
				error: "Task already in terminal state",
			});
			return jsonRpcError(id, {
				code: A2A_ERROR_CODES.TASK_ALREADY_COMPLETED,
				message: `Task ${parsed.data.id} is already ${existing.status.code}`,
			});
		}

		if (config.handler.onCancel) {
			try {
				const canceled = await config.handler.onCancel(parsed.data.id, contextFor(agentId));
				const other = await taskStore.get(canceled.id);
				if (other && !(await mayAccess(other, agentId))) {
					return refuseTask(id, A2A_METHODS.CANCEL_TASK, agentId, canceled.id);
				}
				await taskStore.set(canceled.id, withOwner(canceled, ownerOf(other ?? existing)));
				await audit({
					method: A2A_METHODS.CANCEL_TASK,
					agentId,
					taskId: canceled.id,
					success: true,
				});
				return jsonRpcSuccess(id, withoutOwner(canceled));
			} catch (err) {
				if (err instanceof TaskRefused) {
					return refuseTask(id, A2A_METHODS.CANCEL_TASK, agentId, err.taskId);
				}
				const message = err instanceof Error ? err.message : "Cancel failed";
				await audit({
					method: A2A_METHODS.CANCEL_TASK,
					agentId,
					taskId: parsed.data.id,
					success: false,
					error: message,
				});
				return jsonRpcError(id, {
					code: A2A_ERROR_CODES.INTERNAL_ERROR,
					message,
				});
			}
		}

		// Default cancellation
		const canceled: A2ATask = {
			...existing,
			status: { code: "canceled", message: "Canceled by client" },
			updatedAt: new Date().toISOString(),
		};
		await taskStore.set(canceled.id, canceled);
		await audit({
			method: A2A_METHODS.CANCEL_TASK,
			agentId,
			taskId: canceled.id,
			success: true,
		});
		return jsonRpcSuccess(id, withoutOwner(canceled));
	}

	async function handleStreamingMessage(
		id: string | number,
		params: unknown,
		agentId: string | null,
	): Promise<Response> {
		if (!config.handler.onMessageStream) {
			return jsonRpcError(id, {
				code: A2A_ERROR_CODES.METHOD_NOT_FOUND,
				message: "Streaming not supported by this agent",
			});
		}

		const parsed = A2ASendMessageParamsSchema.safeParse(params);
		if (!parsed.success) {
			return jsonRpcError(id, {
				code: A2A_ERROR_CODES.INVALID_PARAMS,
				message: "Invalid params",
			});
		}

		const foreign = await foreignReference(parsed.data.message.referenceTaskIds, agentId);
		if (foreign !== undefined) {
			return refuseTask(id, A2A_METHODS.SEND_STREAMING_MESSAGE, agentId, foreign);
		}

		const context = contextFor(agentId);
		const encoder = new TextEncoder();
		let disconnected = false;
		const readable = new ReadableStream({
			async start(controller) {
				const send = (data: string) => {
					if (!disconnected) controller.enqueue(encoder.encode(`data: ${data}\n\n`));
				};
				try {
					const events = config.handler.onMessageStream?.(
						parsed.data.message,
						parsed.data.configuration,
						context,
					);
					// Leaving the loop returns the iterator, so the handler's `finally` runs.
					for await (const event of events ?? []) {
						if (disconnected) break;
						send(JSON.stringify(publicEvent(event)));
					}
					send("[DONE]");
				} catch (err) {
					send(
						JSON.stringify({
							type: "error",
							error: {
								code:
									err instanceof TaskRefused
										? A2A_ERROR_CODES.TASK_NOT_FOUND
										: A2A_ERROR_CODES.INTERNAL_ERROR,
								message: err instanceof Error ? err.message : "Stream error",
							},
						}),
					);
				}
				if (!disconnected) controller.close();
				void audit({
					method: A2A_METHODS.SEND_STREAMING_MESSAGE,
					agentId,
					success: true,
				});
			},
			cancel() {
				disconnected = true;
			},
		});

		return new Response(readable, {
			status: 200,
			headers: {
				"Content-Type": "text/event-stream",
				"Cache-Control": "no-cache",
				Connection: "keep-alive",
			},
		});
	}

	async function handleRequest(request: Request): Promise<Response> {
		const url = new URL(request.url);

		if (request.method === "GET" && url.pathname.endsWith(A2A_WELL_KNOWN_PATH)) {
			return new Response(JSON.stringify(config.agentCard), {
				status: 200,
				headers: { "Content-Type": "application/json" },
			});
		}

		// Only POST for JSON-RPC
		if (request.method !== "POST") {
			return new Response("Method Not Allowed", { status: 405 });
		}

		const auth = await authenticate(request);
		if (auth.error) return auth.error;
		const agentId = auth.agentId;

		let body: unknown;
		try {
			body = await request.json();
		} catch {
			return jsonRpcError(null, {
				code: A2A_ERROR_CODES.PARSE_ERROR,
				message: "Invalid JSON",
			});
		}

		const envelope = A2AJsonRpcRequestSchema.safeParse(body);
		if (!envelope.success) {
			return jsonRpcError(null, {
				code: A2A_ERROR_CODES.INVALID_REQUEST,
				message: "Invalid JSON-RPC request",
			});
		}

		const { id: reqId, method, params } = envelope.data;

		switch (method) {
			case A2A_METHODS.SEND_MESSAGE:
				return handleSendMessage(reqId, params, agentId);

			case A2A_METHODS.GET_TASK:
				return handleGetTask(reqId, params, agentId);

			case A2A_METHODS.CANCEL_TASK:
				return handleCancelTask(reqId, params, agentId);

			case A2A_METHODS.SEND_STREAMING_MESSAGE:
				return handleStreamingMessage(reqId, params, agentId);

			default:
				await audit({
					method,
					agentId,
					success: false,
					error: "Method not found",
				});
				return jsonRpcError(reqId, {
					code: A2A_ERROR_CODES.METHOD_NOT_FOUND,
					message: `Unknown method: ${method}`,
				});
		}
	}

	return { handleRequest, taskStore: serverStore };
}
