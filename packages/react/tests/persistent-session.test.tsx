/** `usePersistentSession`: no early signed in UI, the remember choice, refresh and outages. */
import type { ReactNode } from "react";
import { act, StrictMode, useEffect } from "react";
import type { Root } from "react-dom/client";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { TheAuthProvider } from "../src/context.js";
import { usePersistentSession } from "../src/persistent.js";

const USER = { id: "u1", email: "ada@example.com" };
const json = (status: number, body: unknown) =>
	new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});

type Persistent = ReturnType<typeof usePersistentSession>;
let latest: Persistent | null = null;
let seen: Array<{ status: string; user: string | null }> = [];
let root: Root | null = null;

function Probe() {
	const value = usePersistentSession();
	seen.push({ status: value.status, user: value.user?.id ?? null });
	useEffect(() => {
		latest = value;
	});
	return null;
}

function render(ui: ReactNode) {
	const container = document.createElement("div");
	document.body.appendChild(container);
	root = createRoot(container);
	void act(() => {
		root?.render(ui);
	});
}

async function settle() {
	for (let i = 0; i < 10; i++) {
		await act(async () => {
			await new Promise((r) => setTimeout(r, 2));
		});
	}
}

const app = (
	<StrictMode>
		<TheAuthProvider>
			<Probe />
		</TheAuthProvider>
	</StrictMode>
);

const storeSession = () =>
	window.localStorage.setItem("theauth_session", JSON.stringify({ token: "old", user: USER }));

afterEach(() => {
	void act(() => root?.unmount());
	root = null;
	latest = null;
	seen = [];
});

describe("usePersistentSession", () => {
	it("shows nothing signed in until the server answers, then refreshes an expired session", async () => {
		storeSession();
		let alive = false;
		let release = () => {};
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		const calls: string[] = [];
		vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
			const path = String(input);
			calls.push(path);
			await gate;
			if (path.endsWith("/auth/session/refresh")) {
				alive = true;
				return json(200, { ok: true, rotated: true });
			}
			return alive ? json(200, { user: USER }) : json(401, { code: "session_expired" });
		});

		render(app);
		await settle();
		expect(seen.every((s) => s.status === "loading" && s.user === null)).toBe(true);

		release();
		await settle();
		expect(latest?.status).toBe("authenticated");
		expect(latest?.user?.id).toBe("u1");
		expect(calls.filter((c) => c.endsWith("/refresh"))).toHaveLength(1);
	});

	it("ends signed out when the device is over", async () => {
		storeSession();
		vi.stubGlobal("fetch", async (input: RequestInfo | URL) =>
			String(input).endsWith("/refresh")
				? json(401, { error: { code: "remember_expired", message: "expired" } })
				: json(401, { code: "session_expired" }),
		);
		render(app);
		await settle();
		expect(latest?.status).toBe("unauthenticated");
		expect(seen.some((s) => s.status === "authenticated")).toBe(false);
	});

	it("stays signed in through a 5xx on refresh", async () => {
		storeSession();
		vi.stubGlobal("fetch", async (input: RequestInfo | URL) =>
			String(input).endsWith("/refresh")
				? json(503, { error: { code: "refresh_unavailable", message: "busy" } })
				: json(401, { code: "session_expired" }),
		);
		render(app);
		await settle();
		expect(latest?.status).toBe("authenticated");
	});

	it("sends the remember choice with sign in", async () => {
		const bodies: unknown[] = [];
		vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
			if (!String(input).endsWith("/sign-in")) return json(401, { error: "Not authenticated" });
			bodies.push(JSON.parse(String(init?.body)));
			return json(200, { user: USER, session: { token: "tok" } });
		});
		render(app);
		await settle();
		await act(async () => {
			await latest?.signIn("ada", "pw", { remember: true });
		});
		expect(bodies).toEqual([{ username: "ada", password: "pw", remember: true }]);
		expect(latest?.status).toBe("authenticated");
	});
});
