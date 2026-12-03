/** Persistent sessions in the client: remember, refresh, single retry, locks and tab sync. */
import { afterEach, describe, expect, it } from "vitest";
import type { LockManagerLike, SessionStorageLike, SyncChannelLike } from "../src/index.js";
import { createSessionRefresher, createSessionStore } from "../src/index.js";

const USER = { id: "u1", email: "ada@example.com" };

function json(status: number, body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

function memoryStorage(): SessionStorageLike & { map: Map<string, string> } {
	const map = new Map<string, string>();
	return {
		map,
		getItem: (k) => map.get(k) ?? null,
		setItem: (k, v) => void map.set(k, v),
		removeItem: (k) => void map.delete(k),
	};
}

interface Call {
	method: string;
	path: string;
	auth: string | null;
	body: string | null;
}

/** A server with one session that can be expired, shaped like the core routes. */
function fakeServer() {
	const s = {
		alive: false,
		remembered: true,
		refreshReply: null as null | (() => Response | Promise<Response>),
		calls: [] as Call[],
		count: (path: string) => s.calls.filter((c) => c.path.endsWith(path)).length,
		fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
			const path = String(input);
			const method = init?.method ?? "GET";
			const auth = new Headers(init?.headers).get("authorization");
			s.calls.push({ method, path, auth, body: (init?.body as string | undefined) ?? null });
			if (path.endsWith("/auth/session/refresh")) {
				await new Promise((r) => setTimeout(r, 5));
				if (s.refreshReply) return s.refreshReply();
				if (!s.remembered) {
					return json(401, { error: { code: "remember_invalid", message: "no" } });
				}
				const rotated = !s.alive;
				s.alive = true;
				return json(200, { ok: true, rotated, sessionExpiresAt: "2999-01-01T00:00:00Z" });
			}
			if (path.endsWith("/sign-in")) {
				s.alive = true;
				return json(200, { user: USER, session: { token: "tok1" } });
			}
			if (path.endsWith("/auth/sign-out")) {
				s.alive = false;
				s.remembered = false;
				return json(200, { success: true });
			}
			// A stale bearer wins over the cookie, as on the server.
			const ok = s.alive && auth === null;
			const code = s.remembered ? { code: "session_expired" } : {};
			if (path.endsWith("/auth/session")) {
				if (ok || (s.alive && auth === "Bearer tok1")) return json(200, { user: USER });
				return json(401, { error: "Not authenticated", ...code });
			}
			if (path.endsWith("/data")) {
				return ok
					? json(200, { value: 1 })
					: json(401, { error: { ...code, message: "Not authenticated" } });
			}
			return json(404, {});
		}) as typeof fetch,
	};
	return s;
}

/** Serializes callbacks per name, like `navigator.locks`. */
function fakeLocks(): LockManagerLike & { names: string[] } {
	const tails = new Map<string, Promise<unknown>>();
	const names: string[] = [];
	return {
		names,
		request<T>(name: string, run: () => Promise<T>): Promise<T> {
			names.push(name);
			const next = (tails.get(name) ?? Promise.resolve()).then(run, run);
			tails.set(name, next);
			return next;
		},
	};
}

function fakeBus() {
	const open = new Set<SyncChannelLike>();
	return {
		open,
		create(_name: string): SyncChannelLike {
			const channel: SyncChannelLike = {
				onmessage: null,
				postMessage(data) {
					for (const other of open) {
						if (other !== channel) queueMicrotask(() => other.onmessage?.({ data }));
					}
				},
				close: () => void open.delete(channel),
			};
			open.add(channel);
			return channel;
		},
	};
}

const tick = () => new Promise((r) => setTimeout(r, 30));
const stores: Array<{ destroy(): void }> = [];
function track<T extends { destroy(): void }>(store: T): T {
	stores.push(store);
	return store;
}
afterEach(() => {
	for (const s of stores.splice(0)) s.destroy();
});

describe("signIn remember", () => {
	it("sends remember only when asked", async () => {
		const s = fakeServer();
		const store = track(createSessionStore({ fetch: s.fetch }));
		await store.signIn("ada", "pw");
		await store.signIn("ada", "pw", { remember: true });
		await store.signIn("ada", "pw", { remember: false });
		const bodies = s.calls.map((c) => JSON.parse(c.body ?? "{}"));
		expect(bodies[0]).toEqual({ username: "ada", password: "pw" });
		expect(bodies[1].remember).toBe(true);
		expect(bodies[2].remember).toBe(false);
	});
});

describe("refreshSession", () => {
	it("posts once for parallel callers in a tab", async () => {
		const s = fakeServer();
		const store = track(createSessionStore({ fetch: s.fetch }));
		const results = await Promise.all(Array.from({ length: 20 }, () => store.refreshSession()));
		expect(results.every((r) => r.success)).toBe(true);
		expect(s.count("/auth/session/refresh")).toBe(1);
		expect(s.calls[0]?.method).toBe("POST");
		expect(s.calls[0]?.auth).toBeNull();
	});

	it("drops the stored bearer token after a refresh", async () => {
		const s = fakeServer();
		const storage = memoryStorage();
		const store = track(createSessionStore({ fetch: s.fetch, storage }));
		await store.signIn("ada", "pw", { remember: true });
		s.alive = false;
		await store.refresh();
		expect(store.getState().session?.user.id).toBe("u1");
		expect(store.getState().session?.token).toBe("");
		expect(storage.map.get("theauth_session")).toBeUndefined();
		expect(s.count("/auth/session/refresh")).toBe(1);
	});

	it("signs out when the device is over", async () => {
		const s = fakeServer();
		const store = track(createSessionStore({ fetch: s.fetch }));
		await store.signIn("ada", "pw", { remember: true });
		s.alive = false;
		s.refreshReply = () => json(401, { error: { code: "remember_reused", message: "reused" } });
		const result = await store.refreshSession();
		expect(result).toMatchObject({ success: false, code: "remember_reused", sessionEnded: true });
		expect(store.getState().session).toBeNull();
	});

	it("keeps a live session when there is nothing to refresh", async () => {
		const s = fakeServer();
		const store = track(createSessionStore({ fetch: s.fetch }));
		await store.signIn("ada", "pw");
		s.remembered = false;
		await store.refreshSession();
		expect(store.getState().session?.user.id).toBe("u1");
	});

	it.each([
		["network error", () => Promise.reject(new TypeError("offline"))],
		["503", () => json(503, { error: { code: "refresh_unavailable", message: "busy" } })],
		["429", () => json(429, { error: { code: "rate_limited", message: "slow" } })],
		["404", () => json(404, {})],
	])("keeps the session on a %s", async (_name, reply) => {
		const s = fakeServer();
		const store = track(createSessionStore({ fetch: s.fetch }));
		await store.signIn("ada", "pw", { remember: true });
		s.alive = false;
		s.refreshReply = reply;
		await store.refresh();
		expect(store.getState().session?.user.id).toBe("u1");
		expect(await store.refreshSession()).toMatchObject({ success: false, sessionEnded: false });
		expect(store.getState().session?.user.id).toBe("u1");
	});

	it("gives up on a hung refresh", async () => {
		const hang = ((_: unknown, init?: RequestInit) =>
			new Promise((_resolve, reject) => {
				init?.signal?.addEventListener("abort", () => reject(new Error("aborted")));
			})) as typeof fetch;
		const refresher = createSessionRefresher({ fetch: hang, tabs: { refreshTimeoutMs: 10 } });
		expect(await refresher.refresh()).toMatchObject({ success: false, status: 0 });
	});
});

describe("store.fetch", () => {
	it("retries once after session_expired, without the stale bearer", async () => {
		const s = fakeServer();
		const store = track(createSessionStore({ fetch: s.fetch }));
		await store.signIn("ada", "pw", { remember: true });
		s.alive = false;
		const res = await store.fetch("/api/data", { headers: { Authorization: "Bearer tok1" } });
		expect(res.status).toBe(200);
		expect(s.count("/data")).toBe(2);
		expect(s.count("/auth/session/refresh")).toBe(1);
	});

	it("never retries more than once", async () => {
		const s = fakeServer();
		s.refreshReply = () => json(200, { ok: true, rotated: false });
		const store = track(createSessionStore({ fetch: s.fetch }));
		const res = await store.fetch("/api/data");
		expect(res.status).toBe(401);
		expect(s.count("/data")).toBe(2);
		expect(s.count("/auth/session/refresh")).toBe(1);
	});

	it("leaves other 401 responses alone", async () => {
		const s = fakeServer();
		s.remembered = false;
		const store = track(createSessionStore({ fetch: s.fetch }));
		expect((await store.fetch("/api/data")).status).toBe(401);
		expect(s.count("/auth/session/refresh")).toBe(0);
	});

	it("surfaces a 5xx or network failure of the refresh instead of the 401", async () => {
		const s = fakeServer();
		const store = track(createSessionStore({ fetch: s.fetch }));
		s.refreshReply = () => json(503, { error: { code: "refresh_unavailable", message: "busy" } });
		expect((await store.fetch("/api/data")).status).toBe(503);
		s.refreshReply = () => Promise.reject(new TypeError("offline"));
		await expect(store.fetch("/api/data")).rejects.toThrow("offline");
	});

	it("replays a Request body", async () => {
		const bodies: string[] = [];
		let alive = false;
		const f = (async (input: RequestInfo | URL) => {
			if (String(input).endsWith("/auth/session/refresh")) {
				alive = true;
				return json(200, { ok: true, rotated: true });
			}
			bodies.push(await (input as Request).text());
			return alive ? json(200, {}) : json(401, { code: "session_expired" });
		}) as typeof fetch;
		const refresher = createSessionRefresher({ fetch: f });
		const res = await refresher.fetch(
			new Request("http://localhost/x", { method: "POST", body: "payload" }),
		);
		expect(res.status).toBe(200);
		expect(bodies).toEqual(["payload", "payload"]);
	});
});

describe("across tabs", () => {
	it("serializes refreshes with the lock manager", async () => {
		const s = fakeServer();
		const locks = fakeLocks();
		let running = 0;
		let peak = 0;
		const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
			running += 1;
			peak = Math.max(peak, running);
			try {
				return await s.fetch(input, init);
			} finally {
				running -= 1;
			}
		}) as typeof fetch;
		const a = createSessionRefresher({ fetch: f, tabs: { locks } });
		const b = createSessionRefresher({ fetch: f, tabs: { locks } });
		await Promise.all([a.refresh(), b.refresh()]);
		expect(peak).toBe(1);
		expect(locks.names).toHaveLength(2);
	});

	it("falls back to a storage lease without a lock manager", async () => {
		const s = fakeServer();
		const storage = memoryStorage();
		let running = 0;
		let peak = 0;
		const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
			running += 1;
			peak = Math.max(peak, running);
			try {
				return await s.fetch(input, init);
			} finally {
				running -= 1;
			}
		}) as typeof fetch;
		const tabs = { locks: null };
		const a = createSessionRefresher({ fetch: f, storage, tabs });
		const first = a.refresh();
		await new Promise((r) => setTimeout(r, 1));
		const b = createSessionRefresher({ fetch: f, storage, tabs });
		const results = await Promise.all([first, b.refresh()]);
		expect(results.every((r) => r.success)).toBe(true);
		expect(peak).toBe(1);
		expect(storage.map.size).toBe(0);
	});

	it("still refreshes when the lock manager refuses", async () => {
		const s = fakeServer();
		const locks: LockManagerLike = { request: () => Promise.reject(new Error("SecurityError")) };
		const refresher = createSessionRefresher({ fetch: s.fetch, tabs: { locks } });
		expect((await refresher.refresh()).success).toBe(true);
	});

	it("shares sign in and sign out", async () => {
		const s = fakeServer();
		s.remembered = false;
		const bus = fakeBus();
		const tabs = { createChannel: bus.create };
		const a = track(createSessionStore({ fetch: s.fetch, tabs }));
		const b = track(createSessionStore({ fetch: s.fetch, tabs }));
		const stop = [a.subscribe(() => {}), b.subscribe(() => {})];
		await b.refresh();
		expect(b.getState().session).toBeNull();

		await a.signIn("ada", "pw");
		await tick();
		expect(b.getState().session?.user.id).toBe("u1");

		await a.signOut();
		await tick();
		expect(b.getState().session).toBeNull();
		for (const off of stop) off();
		expect(bus.open.size).toBe(0);
	});

	it("falls back to storage events without BroadcastChannel", async () => {
		const s = fakeServer();
		const storage = memoryStorage();
		const listeners = new Set<(e: { key: string | null; newValue: string | null }) => void>();
		const window = {
			addEventListener: (_: string, fn: never) => void listeners.add(fn),
			removeEventListener: (_: string, fn: never) => void listeners.delete(fn),
		};
		const tabs = { createChannel: null, window };
		const written: Array<[string, string]> = [];
		const spy: SessionStorageLike = {
			...storage,
			setItem(k, v) {
				written.push([k, v]);
				storage.setItem(k, v);
			},
		};
		const a = track(createSessionStore({ fetch: s.fetch, storage: spy, tabs }));
		const b = track(createSessionStore({ fetch: s.fetch, storage, tabs }));
		await a.signIn("ada", "pw");
		const stop = b.subscribe(() => {});
		await b.refresh();
		await a.signOut();
		const [key, value] = written.at(-1) ?? ["", ""];
		expect(value).not.toContain("tok1");
		for (const fn of listeners) fn({ key, newValue: value });
		expect(b.getState().session).toBeNull();
		stop();
		expect(listeners.size).toBe(0);
	});
});

describe("isResolved", () => {
	it("stays false while a stored session is unconfirmed, also across destroy", async () => {
		const s = fakeServer();
		s.alive = true;
		const storage = memoryStorage();
		storage.setItem("theauth_session", JSON.stringify({ token: "tok1", user: USER }));
		const store = track(createSessionStore({ fetch: s.fetch, storage }));
		expect(store.isResolved()).toBe(false);
		const first = store.refresh();
		store.destroy();
		expect(store.isResolved()).toBe(false);
		const second = store.refresh();
		await Promise.all([first, second]);
		expect(store.isResolved()).toBe(true);
		expect(s.count("/auth/session")).toBe(2);
	});
});
