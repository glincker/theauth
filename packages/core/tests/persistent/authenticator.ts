/** Virtual authenticators for the conformance harness: an ES256 passkey and an RFC 6238 TOTP. */

import { createHmac } from "node:crypto";
import { toBase64Url } from "../../src/crypto/web-crypto.js";

export const RP_ID = "app.example.com";

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function fromBase32(text: string): Uint8Array {
	const out: number[] = [];
	let bits = 0;
	let value = 0;
	for (const char of text) {
		value = (value << 5) | BASE32.indexOf(char);
		bits += 5;
		if (bits >= 8) {
			out.push((value >>> (bits - 8)) & 0xff);
			bits -= 8;
		}
	}
	return Uint8Array.from(out);
}

/** The code for the real current time, which is what the TOTP module checks. */
export function totpCode(secret: string): string {
	const counter = new Uint8Array(8);
	new DataView(counter.buffer).setUint32(4, Math.floor(Date.now() / 30_000));
	const digest = createHmac("sha1", fromBase32(secret)).update(counter).digest();
	const offset = (digest[19] ?? 0) & 0xf;
	const number = new DataView(digest.buffer, digest.byteOffset).getUint32(offset) & 0x7fffffff;
	return String(number % 1_000_000).padStart(6, "0");
}

function derInteger(bytes: Uint8Array): number[] {
	let i = 0;
	while (i < bytes.length - 1 && bytes[i] === 0) i++;
	const trimmed = [...bytes.slice(i)];
	if ((trimmed[0] ?? 0) & 0x80) trimmed.unshift(0);
	return [0x02, trimmed.length, ...trimmed];
}

export interface Authenticator {
	credentialId: string;
	publicKey: string;
	assert(challenge: string): Promise<Record<string, unknown>>;
}

export async function makeAuthenticator(credentialId: string): Promise<Authenticator> {
	const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
		"sign",
		"verify",
	]);
	const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
	// COSE_Key map: kty=2 (EC2), alg=-7 (ES256), crv=1 (P-256), x, y.
	const cose = Uint8Array.from([
		...[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20],
		...raw.slice(1, 33),
		...[0x22, 0x58, 0x20],
		...raw.slice(33),
	]);
	const digest = async (data: Uint8Array<ArrayBuffer>) =>
		new Uint8Array(await crypto.subtle.digest("SHA-256", data));
	let counter = 0;
	return {
		credentialId,
		publicKey: toBase64Url(cose),
		async assert(challenge) {
			counter += 1;
			const authData = new Uint8Array(37);
			authData.set(await digest(new TextEncoder().encode(RP_ID)), 0);
			authData[32] = 0x05;
			new DataView(authData.buffer).setUint32(33, counter);
			const clientData = new TextEncoder().encode(
				JSON.stringify({ type: "webauthn.get", challenge, origin: `https://${RP_ID}` }),
			);
			const signed = new Uint8Array([...authData, ...(await digest(clientData))]);
			const signature = new Uint8Array(
				await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, signed),
			);
			const r = derInteger(signature.slice(0, 32));
			const s = derInteger(signature.slice(32));
			return {
				id: credentialId,
				rawId: credentialId,
				type: "public-key",
				response: {
					clientDataJSON: toBase64Url(clientData),
					authenticatorData: toBase64Url(authData),
					signature: toBase64Url(Uint8Array.from([0x30, r.length + s.length, ...r, ...s])),
				},
			};
		},
	};
}
