/** Federation tokens must name this instance as audience and carry the federation token type. */
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import type { FederationConfig } from "../src/auth/federation.js";
import { createFederationModule } from "../src/auth/federation.js";

async function pair(extra: Partial<FederationConfig> = {}) {
	const { publicKey, privateKey } = await generateKeyPair("EdDSA", { extractable: true });
	const a = createFederationModule({
		instanceId: "a",
		instanceUrl: "https://a.example.com",
		signingKey: privateKey,
	});
	const b = createFederationModule({
		instanceId: "b",
		instanceUrl: "https://b.example.com",
		signingKey: (await generateKeyPair("EdDSA", { extractable: true })).privateKey,
		trustedInstances: [
			{
				instanceId: "a",
				instanceUrl: "https://a.example.com",
				publicKey: await exportJWK(publicKey),
			},
		],
		...extra,
	});
	const issue = async (targetInstance?: string) => {
		const out = await a.issueFederationToken({ agentId: "x", targetInstance });
		if (!out.success) throw new Error(out.error.message);
		return out.data.token;
	};
	const code = async (token: string) => {
		const out = await b.verifyFederationToken(token);
		return out.success ? "ok" : out.error.code;
	};
	return { privateKey, issue, code };
}

describe("federation token audience and type", () => {
	it("requires an audience that names this instance", async () => {
		const { issue, code } = await pair();
		expect(await code(await issue("b"))).toBe("ok");
		expect(await code(await issue("c"))).toBe("FEDERATION_AUDIENCE_MISMATCH");
		expect(await code(await issue())).toBe("FEDERATION_AUDIENCE_MISMATCH");
	});

	it("allowMissingAudience accepts a token with none, never one for another instance", async () => {
		const { issue, code } = await pair({ allowMissingAudience: true });
		expect(await code(await issue())).toBe("ok");
		expect(await code(await issue("c"))).toBe("FEDERATION_AUDIENCE_MISMATCH");
	});

	it("refuses another kind of JWT signed with the same key", async () => {
		const { privateKey, code } = await pair();
		for (const typ of ["JWT", "at+jwt", undefined]) {
			const token = await new SignJWT({})
				.setProtectedHeader({ alg: "EdDSA", ...(typ ? { typ } : {}) })
				.setIssuer("a")
				.setSubject("x")
				.setAudience("b")
				.setIssuedAt()
				.setExpirationTime("1m")
				.sign(privateKey);
			expect(await code(token)).toBe("FEDERATION_VERIFY_FAILED");
		}
	});
});
