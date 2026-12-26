import { describe, expect, it } from "vitest";
import { createAdapterAdmission } from "../src/adapter-admit.js";

const path = "/auth/sso/saml/sso_1/acs";
const post = (url: string, cookie: string) =>
	new Request(`https://app.example.com${url}`, {
		method: "POST",
		headers: { origin: "https://idp.example.com", "sec-fetch-site": "cross-site", cookie },
	});

describe("SAML ACS cross-site post", () => {
	const admission = createAdapterAdmission({ rateLimit: false });

	it("is admitted when it carries only sign-in cookies", async () => {
		expect(await admission.admit(post(path, "__Host-theauth_sso_saml_abc=1"), path)).toBeNull();
	});

	it("is refused when a session cookie comes with it", async () => {
		const res = await admission.admit(post(path, "__Host-theauth_sso_saml_abc=1; session=x"), path);
		expect(res?.status).toBe(403);
	});

	it("is refused on any other route", async () => {
		const other = "/auth/sso/connections";
		const res = await admission.admit(post(other, "__Host-theauth_sso_saml_abc=1"), other);
		expect(res?.status).toBe(403);
	});
});
