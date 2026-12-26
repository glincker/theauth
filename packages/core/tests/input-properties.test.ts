import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { normalizeEmail } from "../src/auth/normalize-email.js";
import { isAllowedRedirectUri } from "../src/auth/oidc-provider-helpers.js";

describe("properties of untrusted input", () => {
	it("only ever allows https or loopback http redirect URIs", () => {
		void fc.assert(
			fc.property(fc.oneof(fc.string(), fc.webUrl({ withFragments: true })), (uri) => {
				if (!isAllowedRedirectUri(uri)) return;
				const url = new URL(uri);
				expect(uri).not.toContain("#");
				if (url.protocol !== "https:") {
					expect(url.protocol).toBe("http:");
					expect(["localhost", "127.0.0.1", "[::1]"]).toContain(url.hostname);
				}
			}),
			{ numRuns: 500 },
		);
	});

	it("normalizes an email address to a fixed point", () => {
		void fc.assert(
			fc.property(fc.oneof(fc.string(), fc.emailAddress()), (email) => {
				const once = normalizeEmail(email);
				expect(normalizeEmail(once)).toBe(once);
			}),
			{ numRuns: 500 },
		);
	});
});
