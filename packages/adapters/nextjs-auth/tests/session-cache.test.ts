import { describe, expect, it } from "vitest";
import { createAuthConfig } from "../src/config.js";
import { signSessionCache, verifySessionCache } from "../src/session-cache.js";

const SECRET = "a-test-secret-that-is-at-least-32-characters-long";
const entry = {
	user: { id: "u1", email: "u1@example.com" },
	expiresAt: null,
	stampedAt: Date.now(),
};

describe("signed session cache", () => {
	it("round trips for the token it was signed for", async () => {
		const raw = await signSessionCache(SECRET, "token-a", entry);
		expect(await verifySessionCache(SECRET, "token-a", raw, 60_000)).toEqual(entry);
	});

	it("rejects unsigned JSON, another token, another secret and edited payloads", async () => {
		const raw = await signSessionCache(SECRET, "token-a", entry);
		expect(await verifySessionCache(SECRET, "token-a", JSON.stringify(entry), 60_000)).toBeNull();
		expect(await verifySessionCache(SECRET, "token-b", raw, 60_000)).toBeNull();
		expect(await verifySessionCache(`${SECRET}x`, "token-a", raw, 60_000)).toBeNull();
		const [, sig] = raw.split(".");
		const evil = btoa(JSON.stringify({ ...entry, user: { id: "admin" } }))
			.replace(/=+$/, "")
			.replace(/\+/g, "-")
			.replace(/\//g, "_");
		expect(await verifySessionCache(SECRET, "token-a", `${evil}.${sig}`, 60_000)).toBeNull();
	});

	it("rejects entries that are too old or past the session expiry", async () => {
		const old = await signSessionCache(SECRET, "t", { ...entry, stampedAt: Date.now() - 120_000 });
		expect(await verifySessionCache(SECRET, "t", old, 60_000)).toBeNull();
		const expired = await signSessionCache(SECRET, "t", {
			...entry,
			expiresAt: new Date(Date.now() - 1000).toISOString(),
		});
		expect(await verifySessionCache(SECRET, "t", expired, 60_000)).toBeNull();
	});

	it("requires a secret of at least 32 characters when one is given", () => {
		const base = { backendUrl: "https://api.example.com", appUrl: "https://example.com" };
		expect(() => createAuthConfig({ ...base, secret: "short" })).toThrow(/32/);
		expect(createAuthConfig(base).secret).toBeNull();
		expect(createAuthConfig({ ...base, secret: SECRET }).secret).toBe(SECRET);
	});
});
