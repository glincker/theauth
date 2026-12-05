/** Reference TOTP (RFC 6238) for tests that need a valid current code. */

import { createHmac } from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Decode(encoded: string): Uint8Array {
	const str = encoded.toUpperCase().replace(/=+$/, "");
	let bits = 0;
	let value = 0;
	const output: number[] = [];
	for (let i = 0; i < str.length; i++) {
		const idx = BASE32_ALPHABET.indexOf(str[i]);
		if (idx === -1) throw new Error(`Invalid base32 character: ${str[i]}`);
		value = (value << 5) | idx;
		bits += 5;
		if (bits >= 8) {
			output.push((value >>> (bits - 8)) & 255);
			bits -= 8;
		}
	}
	return new Uint8Array(output);
}

export function totpCode(secret: string, timeOffset = 0, period = 30): string {
	const secretBytes = base32Decode(secret);
	const now = Math.floor(Date.now() / 1000) + timeOffset;
	const counter = Math.floor(now / period);

	const counterBuffer = new Uint8Array(8);
	let remaining = counter;
	for (let i = 7; i >= 0; i--) {
		counterBuffer[i] = remaining & 0xff;
		remaining = Math.floor(remaining / 256);
	}

	const hmac = createHmac("sha1", Buffer.from(secretBytes));
	hmac.update(Buffer.from(counterBuffer));
	const digest = new Uint8Array(hmac.digest());

	const offset = digest[19] & 0xf;
	const code =
		(((digest[offset] & 0x7f) << 24) |
			((digest[offset + 1] & 0xff) << 16) |
			((digest[offset + 2] & 0xff) << 8) |
			(digest[offset + 3] & 0xff)) %
		1_000_000;

	return code.toString().padStart(6, "0");
}
