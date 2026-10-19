/**
 * The signature must cover the assertion the login is read from. A valid signature over some
 * other content (for example a signed SignedInfo whose Reference points at nothing in this
 * document, or a signed assertion placed next to an attacker's unsigned one) must not log anyone in.
 */
import { createHash, createSign, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { parseXml, SSO_ERROR, verifySamlSignature } from "../src/auth/sso.js";

const KEYS = generateKeyPairSync("rsa", {
	modulusLength: 2048,
	publicKeyEncoding: { type: "spki", format: "pem" },
	privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const NS = `xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"`;

function assertionBody(email: string): string {
	const soon = new Date(Date.now() + 5 * 60_000).toISOString();
	return (
		`<saml:Issuer>https://idp.example.com</saml:Issuer>` +
		`<saml:Subject><saml:NameID>${email}</saml:NameID></saml:Subject>` +
		`<saml:Conditions NotBefore="${new Date().toISOString()}" NotOnOrAfter="${soon}">` +
		`<saml:AudienceRestriction><saml:Audience>https://app.example.com</saml:Audience></saml:AudienceRestriction>` +
		`</saml:Conditions>`
	);
}

/** A Signature over a SignedInfo whose Reference is `uri` with `digest`, signed by the IdP key. */
function signature(uri: string, digest: string | null): string {
	const signedInfo =
		`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>` +
		`<ds:Reference URI="${uri}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms>` +
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>${digest === null ? "" : `<ds:DigestValue>${digest}</ds:DigestValue>`}</ds:Reference>` +
		`</ds:SignedInfo>`;
	const value = createSign("RSA-SHA256").update(signedInfo).sign(KEYS.privateKey, "base64");
	return (
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${signedInfo}` +
		`<ds:SignatureValue>${value}</ds:SignatureValue></ds:Signature>`
	);
}

function legitAssertion(id: string, email: string): string {
	const open = `<saml:Assertion ID="${id}">`;
	const body = assertionBody(email);
	const digest = createHash("sha256").update(`${open}${body}</saml:Assertion>`).digest("base64");
	return `${open}${signature(`#${id}`, digest)}${body}</saml:Assertion>`;
}

const response = (inner: string) => `<samlp:Response ${NS}>${inner}</samlp:Response>`;

describe("SAML signature binding", () => {
	it("accepts an assertion signed over its own content", async () => {
		const doc = parseXml(response(legitAssertion("_a1", "user@example.com")));
		expect(await verifySamlSignature(doc, KEYS.publicKey)).toBe(true);
	});

	it("rejects a signature whose Reference points at nothing in the document", async () => {
		const evil = `<saml:Assertion ID="_evil">${signature("#_metadata", "AAAA")}${assertionBody("admin@example.com")}</saml:Assertion>`;
		const doc = parseXml(response(evil));
		expect(await verifySamlSignature(doc, KEYS.publicKey)).toBe(false);
	});

	it("rejects a Reference without a digest", async () => {
		const open = `<saml:Assertion ID="_a2">`;
		const body = assertionBody("admin@example.com");
		const sig = signature("#_a2", null);
		const doc = parseXml(response(`${open}${sig}${body}</saml:Assertion>`));
		expect(await verifySamlSignature(doc, KEYS.publicKey)).toBe(false);
	});

	it("rejects a document with a second assertion next to the signed one (wrapping)", async () => {
		const evil = `<saml:Assertion ID="_evil">${assertionBody("admin@example.com")}</saml:Assertion>`;
		const doc = parseXml(response(`${evil}${legitAssertion("_a3", "user@example.com")}`));
		expect(await verifySamlSignature(doc, KEYS.publicKey)).toBe(false);
	});

	it("rejects a signature that sits outside the element it references", async () => {
		const open = `<saml:Assertion ID="_a4">`;
		const body = assertionBody("user@example.com");
		const digest = createHash("sha256").update(`${open}${body}</saml:Assertion>`).digest("base64");
		const doc = parseXml(response(`${signature("#_a4", digest)}${open}${body}</saml:Assertion>`));
		expect(await verifySamlSignature(doc, KEYS.publicKey)).toBe(false);
	});
});

describe("SAML error codes stay available", () => {
	it("keeps the signature error code", () => {
		expect(SSO_ERROR.SAML_SIGNATURE_INVALID).toBe("SAML_SIGNATURE_INVALID");
	});
});
