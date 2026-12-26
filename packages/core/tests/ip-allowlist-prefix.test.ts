import { describe, expect, it } from "vitest";
import { ipEntryCovers, isIPAllowed } from "../src/policy/abac.js";

describe("ip allowlist prefixes", () => {
	for (const entry of [
		"10.0.0.0/0x1f",
		"10.0.0.0/1e1",
		"10.0.0.0/8abc",
		"10.0.0.0/",
		"10.0.0.0/33",
	]) {
		it(`treats ${entry} as matching nothing and narrowing nothing`, () => {
			expect(isIPAllowed([entry], "203.0.113.9")).toBe(false);
			expect(ipEntryCovers("10.0.0.0/8", entry)).toBe(false);
		});
	}

	it("still narrows a well formed range", () => {
		expect(ipEntryCovers("10.0.0.0/8", "10.1.0.0/16")).toBe(true);
		expect(ipEntryCovers("10.1.0.0/16", "10.0.0.0/8")).toBe(false);
	});
});
