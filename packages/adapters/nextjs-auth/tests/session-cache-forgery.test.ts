import type { MockInstance } from "vitest";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createAuthConfig } from "../src/config.js";

vi.mock("server-only", () => ({}));
vi.mock("react", () => ({ cache: <T>(fn: T) => fn }));

const cookieValues = new Map<string, string>();
const mockCookieStore = {
	get: vi.fn((name: string) => {
		const value = cookieValues.get(name);
		return value === undefined ? undefined : { name, value };
	}),
	set: vi.fn(),
	delete: vi.fn(),
};
vi.mock("next/headers", () => ({ cookies: vi.fn().mockResolvedValue(mockCookieStore) }));

const { getServerSession } = await import("../src/server-session.js");

const forged = JSON.stringify({
	user: { id: "admin", email: "admin@example.com", name: "Admin", role: "admin" },
	expiresAt: null,
	stampedAt: Date.now(),
});

const base = {
	backendUrl: "https://api.example.com",
	appUrl: "https://example.com",
	isProd: false,
};

describe("getServerSession with a hand-written session cache cookie", () => {
	let fetchMock: MockInstance;

	beforeEach(() => {
		vi.clearAllMocks();
		cookieValues.clear();
		fetchMock = vi.spyOn(global, "fetch").mockResolvedValue(new Response("{}", { status: 401 }));
	});

	it("returns null without a session token", async () => {
		const config = createAuthConfig(base);
		cookieValues.set(config.cookies.cacheName, forged);
		expect(await getServerSession(config)).toBeNull();
	});

	it("asks the backend instead of trusting the cookie when a token is present", async () => {
		const config = createAuthConfig(base);
		cookieValues.set(config.cookies.cacheName, forged);
		cookieValues.set(`${config.cookies.sessionPrefix}-token`, "not-a-real-token");
		expect(await getServerSession(config)).toBeNull();
		expect(fetchMock).toHaveBeenCalled();
	});

	it("serves a signed cache entry for the same token without calling the backend", async () => {
		const secret = "a-test-secret-that-is-at-least-32-characters-long";
		const config = createAuthConfig({ ...base, secret });
		cookieValues.set(`${config.cookies.sessionPrefix}-token`, "real-token");
		const { signSessionCache } = await import("../src/session-cache.js");
		cookieValues.set(
			config.cookies.cacheName,
			await signSessionCache(secret, "real-token", {
				user: { id: "u1" },
				expiresAt: null,
				stampedAt: Date.now(),
			}),
		);
		const session = await getServerSession(config);
		expect(session?.user).toEqual({ id: "u1" });
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it("does not serve a cache signed for a different token", async () => {
		const secret = "a-test-secret-that-is-at-least-32-characters-long";
		const config = createAuthConfig({ ...base, secret });
		cookieValues.set(`${config.cookies.sessionPrefix}-token`, "attacker-token");
		const { signSessionCache } = await import("../src/session-cache.js");
		cookieValues.set(
			config.cookies.cacheName,
			await signSessionCache(secret, "victim-token", {
				user: { id: "victim" },
				expiresAt: null,
				stampedAt: Date.now(),
			}),
		);
		expect(await getServerSession(config)).toBeNull();
		expect(fetchMock).toHaveBeenCalled();
	});
});
