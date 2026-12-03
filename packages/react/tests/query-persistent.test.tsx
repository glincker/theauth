import { createTheAuthGoClient } from "@glinr/theauth-client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { describe, expect, it, vi } from "vitest";
import { TheAuthQueryProvider, useLogin, useSession } from "../src/query/index.js";

const json = (status: number, body: unknown) =>
	new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});

async function mount<T>(hook: () => T, replies: Array<() => Response>) {
	const calls: Array<{ url: string; body: unknown }> = [];
	const fetchFn = vi.fn(async (url: string, init: RequestInit) => {
		calls.push({ url, body: init.body ? JSON.parse(init.body as string) : undefined });
		return (replies.shift() ?? (() => json(404, {})))();
	});
	const client = createTheAuthGoClient({
		fetch: fetchFn as unknown as typeof fetch,
		tabs: { locks: null },
	});
	const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
	const result: { current: T } = { current: undefined as T };
	function Probe() {
		result.current = hook();
		return null;
	}
	const root = createRoot(document.createElement("div"));
	await act(async () => {
		root.render(
			<QueryClientProvider client={qc}>
				<TheAuthQueryProvider client={client}>
					<Probe />
				</TheAuthQueryProvider>
			</QueryClientProvider>,
		);
	});
	return { result, calls };
}

const flush = () =>
	act(async () => {
		await new Promise((resolve) => setTimeout(resolve, 20));
	});

describe("query hooks with persistent sessions", () => {
	it("sends the remember choice from useLogin", async () => {
		const { result, calls } = await mount(useLogin, [() => json(200, { step: "full" })]);
		await act(async () => {
			await result.current.mutateAsync({ email: "a@b.co", password: "pw", remember: true });
		});
		expect(calls[0]?.body).toEqual({ email: "a@b.co", password: "pw", remember: true });
	});

	it("keeps the user signed in across an expired session", async () => {
		const { result } = await mount(useSession, [
			() => json(401, { code: "session_expired", message: "expired" }),
			() => json(200, { ok: true, rotated: true }),
			() => json(200, { id: "u1" }),
		]);
		await flush();
		expect(result.current.data).toEqual({ id: "u1" });
	});

	it("reports an outage during refresh as an error, not as signed out", async () => {
		const { result } = await mount(useSession, [
			() => json(401, { code: "session_expired", message: "expired" }),
			() => json(503, { code: "refresh_unavailable", message: "later" }),
		]);
		await flush();
		expect(result.current.isError).toBe(true);
		expect(result.current.data).toBeUndefined();
	});
});
