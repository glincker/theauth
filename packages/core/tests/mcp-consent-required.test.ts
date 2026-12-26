/** Without a consent page, a code goes only to clients the operator vouches for. */
import { describe, expect, it } from "vitest";
import type { McpConfig } from "../src/mcp/types.js";
import type { Harness } from "./mcp-test-harness.js";
import { codeFlow, makeHarness, REDIRECT } from "./mcp-test-harness.js";

async function register(h: Harness): Promise<string> {
	const res = await h.mcp.registerClient({
		redirect_uris: [REDIRECT],
		token_endpoint_auth_method: "none",
	});
	if (!res.success) throw new Error(res.error.message);
	return res.data.client_id;
}

const strict = (extra: Partial<McpConfig> = {}) => makeHarness({ skipConsent: false, ...extra });

describe("authorization without a consentPage", () => {
	it("refuses a self-registered client and stores no code", async () => {
		const h = strict();
		await expect(codeFlow(h, await register(h))).rejects.toThrow(/CONSENT_REQUIRED/);
		expect(h.codes.size).toBe(0);
	});

	it("still serves pre-registered clients", async () => {
		const h = strict({ preRegisteredClients: [{ clientId: "first", redirectUris: [REDIRECT] }] });
		expect((await codeFlow(h, "first")).access_token).toBeTruthy();
	});

	it("skipConsent true or a predicate opts clients out", async () => {
		const all = strict({ skipConsent: true });
		expect((await codeFlow(all, await register(all))).access_token).toBeTruthy();
		const seen: string[] = [];
		const some = strict({
			skipConsent: (client) => {
				seen.push(client.clientId);
				return client.clientId === seen[0];
			},
		});
		const a = await register(some);
		const b = await register(some);
		expect((await codeFlow(some, a)).access_token).toBeTruthy();
		await expect(codeFlow(some, b)).rejects.toThrow(/CONSENT_REQUIRED/);
	});

	it("redirects to the consent page when one is configured", async () => {
		const h = strict({ consentPage: "https://auth.theauth.test/consent" });
		await expect(codeFlow(h, await register(h))).rejects.toThrow(/INVALID/);
		expect(h.codes.size).toBe(0);
	});
});

describe("redirect URIs at registration", () => {
	const attempt = (uri: string) =>
		strict().mcp.registerClient({ redirect_uris: [uri], token_endpoint_auth_method: "none" });

	it("allows only http or https for loopback hosts", async () => {
		for (const uri of ["ftp://localhost/cb", "custom://localhost/cb", "custom://127.0.0.1/cb"]) {
			const res = await attempt(uri);
			expect(res.success, uri).toBe(false);
			if (!res.success) expect(res.error.code).toBe("INVALID_REDIRECT_URI");
		}
	});

	it("keeps http loopback and https", async () => {
		for (const uri of [
			"http://localhost:3000/cb",
			"http://127.0.0.1/cb",
			"http://[::1]:8080/cb",
			"https://localhost/cb",
			"https://app.example.com/cb",
		]) {
			expect((await attempt(uri)).success, uri).toBe(true);
		}
		expect((await attempt("http://app.example.com/cb")).success).toBe(false);
	});
});
