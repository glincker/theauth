/** External provider mode against a backend with persistent sessions. */

import type { ReactNode } from "react";
import { act, useContext, useEffect } from "react";
import type { Root } from "react-dom/client";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TheAuthContext, TheAuthProvider } from "../src/context.js";
import type { ExternalAuthConfig, TheAuthContextValue } from "../src/types.js";

let root: Root | null = null;
let latest: TheAuthContextValue | null = null;
let calls: string[] = [];

function Probe() {
	const value = useContext(TheAuthContext);
	useEffect(() => {
		latest = value;
	});
	return null;
}

const json = (status: number, body: unknown) =>
	new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});

const expired = () => json(401, { error: { code: "session_expired", message: "expired" } });
const me = () => json(200, { id: "u1" });
const rotated = () =>
	json(200, {
		ok: true,
		rotated: true,
		sessionExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
	});

function serve(replies: Record<string, Array<() => Response>>) {
	vi.stubGlobal(
		"fetch",
		vi.fn(async (input: string, init?: RequestInit) => {
			const path = new URL(input).pathname;
			calls.push(`${init?.method ?? "GET"} ${path}`);
			const queue = replies[path] ?? [];
			const next = queue.length > 1 ? queue.shift() : queue[0];
			return next ? next() : json(404, {});
		}),
	);
}

const config = (extra: Partial<ExternalAuthConfig> = {}): ExternalAuthConfig => ({
	apiUrl: "http://api.example.com",
	mePath: "/me",
	loginPath: "/login",
	refreshPath: "/auth/session/refresh",
	proactiveRefreshLeadMs: 0,
	retry: { maxRetries: 1, initialDelayMs: 1 },
	...extra,
});

async function render(ui: ReactNode) {
	root = createRoot(document.createElement("div"));
	await act(async () => {
		root?.render(ui);
	});
	await settle();
}

const settle = (ms = 30) =>
	act(async () => {
		await new Promise((resolve) => setTimeout(resolve, ms));
	});

const mount = (extra: Partial<ExternalAuthConfig> = {}) =>
	render(
		<TheAuthProvider external={config(extra)}>
			<Probe />
		</TheAuthProvider>,
	);

beforeEach(() => {
	calls = [];
	latest = null;
});

afterEach(async () => {
	await act(async () => root?.unmount());
	vi.unstubAllGlobals();
});

describe("external provider with persistent sessions", () => {
	it("refreshes once when /me says the session expired", async () => {
		serve({ "/me": [expired, me], "/auth/session/refresh": [rotated] });
		await mount();
		expect(latest?.user?.id).toBe("u1");
		expect(calls).toEqual(["GET /me", "POST /auth/session/refresh", "GET /me"]);
	});

	it.each([
		"remember_invalid",
		"remember_expired",
		"remember_reused",
	])("signs out when the refresh answers %s", async (code) => {
		const onAuthError = vi.fn();
		serve({
			"/me": [expired],
			"/auth/session/refresh": [() => json(401, { error: { code, message: "over" } })],
		});
		await mount({ onAuthError });
		expect(latest?.user).toBeNull();
		expect(onAuthError).toHaveBeenCalledTimes(1);
	});

	it("treats a refused refresh from theauth-go as over", async () => {
		const onAuthError = vi.fn();
		serve({
			"/me": [expired],
			"/auth/session/refresh": [() => json(403, { code: "refresh_denied", message: "no" })],
		});
		await mount({ onAuthError });
		expect(onAuthError).toHaveBeenCalledWith("family_revoked");
	});

	it("keeps the user and does not call onAuthError on a 5xx refresh", async () => {
		const onAuthError = vi.fn();
		serve({ "/me": [me, expired], "/auth/session/refresh": [() => json(503, {})] });
		await mount({ onAuthError });
		await act(async () => {
			await latest?.refresh();
		});
		await settle();
		expect(latest?.user?.id).toBe("u1");
		expect(onAuthError).not.toHaveBeenCalled();
	});

	it("does not spin when a live session makes the refresh a no-op", async () => {
		const kept = () =>
			json(200, {
				ok: true,
				rotated: false,
				sessionExpiresAt: new Date(Date.now() + 1_000).toISOString(),
			});
		serve({ "/me": [me], "/auth/session/refresh": [kept] });
		await mount({ proactiveRefreshLeadMs: 120_000 });
		await settle(100);
		expect(calls.filter((c) => c.startsWith("POST"))).toHaveLength(1);
	});

	it("exposes refreshSession and a fetch that retries once", async () => {
		serve({
			"/me": [me],
			"/auth/session/refresh": [rotated],
			"/data": [expired, () => json(200, { ok: true })],
		});
		await mount();
		await act(async () => {
			const response = await latest?.authFetch?.("http://api.example.com/data");
			expect(response?.status).toBe(200);
			expect((await latest?.refreshSession?.())?.success).toBe(true);
		});
	});

	it("offers neither without a refreshPath", async () => {
		serve({ "/me": [expired] });
		await mount({ refreshPath: undefined });
		expect(latest?.authFetch).toBeUndefined();
		expect(latest?.refreshSession).toBeUndefined();
		expect(calls).toEqual(["GET /me"]);
	});

	it.each([
		[true, "?remember=1"],
		[false, "?remember=0"],
		[undefined, ""],
	])("passes remember=%s to the login redirect", async (remember, query) => {
		serve({ "/me": [me] });
		await mount();
		const location = { href: "" };
		vi.stubGlobal("location", location);
		const original = Object.getOwnPropertyDescriptor(window, "location");
		Object.defineProperty(window, "location", { configurable: true, value: location });
		try {
			await act(async () => {
				await latest?.signIn("", "", remember === undefined ? undefined : { remember });
			});
			expect(location.href).toBe(`http://api.example.com/login${query}`);
		} finally {
			if (original) Object.defineProperty(window, "location", original);
		}
	});
});
