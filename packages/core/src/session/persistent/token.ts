/** Remember token format and derivation. Only `sha256(verifier)` is ever stored. */

import { SignJWT } from "jose";
import {
	constantTimeEqual,
	hmacSha256Raw,
	randomBytes,
	sha256,
	toBase64Url,
} from "../../crypto/web-crypto.js";

const DERIVE_PREFIX = "theauth.persist.v1";
const VERIFIER_MIN = 32;
const VERIFIER_MAX = 128;
const FAMILY_ID = /^[A-Za-z0-9_-]{8,64}$/;

export interface ParsedToken {
	familyId: string;
	verifier: string;
}

export function formatToken(familyId: string, verifier: string): string {
	return `${familyId}.${verifier}`;
}

export function parseToken(token: string): ParsedToken | null {
	const dot = token.indexOf(".");
	if (dot < 0) return null;
	const familyId = token.slice(0, dot);
	const verifier = token.slice(dot + 1);
	if (verifier.length < VERIFIER_MIN || verifier.length > VERIFIER_MAX) return null;
	if (!FAMILY_ID.test(familyId)) return null;
	return { familyId, verifier };
}

export function hashVerifier(verifier: string): Promise<string> {
	return sha256(verifier);
}

/** Constant time comparison of two strings, for hashes and signatures. */
export function sameText(a: string, b: string): boolean {
	const encoder = new TextEncoder();
	return constantTimeEqual(encoder.encode(a), encoder.encode(b));
}

export function randomVerifier(): string {
	return toBase64Url(randomBytes(32));
}

export async function mac(secret: string, data: string): Promise<string> {
	return toBase64Url(await hmacSha256Raw(secret, `${DERIVE_PREFIX}|${data}`));
}

export interface Successor {
	verifier: string;
	/** Goes into the successor session token, so it cannot be predicted without the secret. */
	sessionNonce: string;
}

/** Computed from the presented token, so every instance holding the secret hands out identical cookies without storing plaintext. */
export async function derive(
	secret: string,
	familyId: string,
	generation: number,
	presented: string,
): Promise<Successor> {
	const tail = `${familyId}|${generation}|${presented}`;
	return {
		verifier: await mac(secret, `remember|${tail}`),
		sessionNonce: await mac(secret, `session|${tail}`),
	};
}

/** A session token that depends only on stored family state and the nonce, so a replay rebuilds it byte for byte. */
export function signSessionToken(
	signingSecret: string,
	input: { sessionId: string; nonce: string; issuedAt: number; expiresAt: number },
): Promise<string> {
	return new SignJWT({ sub: input.sessionId, jti: input.nonce })
		.setProtectedHeader({ alg: "HS256" })
		.setIssuedAt(input.issuedAt)
		.setExpirationTime(input.expiresAt)
		.sign(new TextEncoder().encode(signingSecret));
}
