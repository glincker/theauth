import { describe, expect, it } from "vitest";
import { trimTrailingSlashes } from "../src/session-refresh.js";

describe("trimTrailingSlashes", () => {
	it("drops only the trailing slashes", () => {
		expect(trimTrailingSlashes("/api/theauth")).toBe("/api/theauth");
		expect(trimTrailingSlashes("https://a.test/api//")).toBe("https://a.test/api");
		expect(trimTrailingSlashes("//a//b///")).toBe("//a//b");
		expect(trimTrailingSlashes("///")).toBe("");
		expect(trimTrailingSlashes("")).toBe("");
	});

	it("handles a long run of slashes followed by another character", () => {
		const input = `${"/".repeat(200_000)}x`;
		expect(trimTrailingSlashes(input)).toBe(input);
	});
});
