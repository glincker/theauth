/**
 * Signed session cache cookie. The cache lets getServerSession skip the backend call, so it must
 * not be forgeable: the value is `base64url(json).base64url(hmac)` where the HMAC (SHA-256) covers
 * the payload and a hash of the session token the entry was issued for. A cookie written by hand,
 * edited, or copied from another session fails the check and the backend is asked instead.
 * Web Crypto only, so it also runs on the Edge runtime.
 */
import type { SessionCacheEntry } from "./types.js";

const DOMAIN = "theauth-nextjs-session-cache.v1";
const encoder = new TextEncoder();

function toBase64Url(bytes: Uint8Array): string {
	let bin = "";
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text: string): Uint8Array | null {
	try {
		const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
		return Uint8Array.from(bin, (c) => c.charCodeAt(0));
	} catch {
		return null;
	}
}

async function tokenDigest(token: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", encoder.encode(token));
	return toBase64Url(new Uint8Array(digest));
}

async function hmacKey(secret: string): Promise<CryptoKey> {
	return crypto.subtle.importKey(
		"raw",
		encoder.encode(`${DOMAIN}:${secret}`),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign", "verify"],
	);
}

async function message(payload: string, token: string): Promise<ArrayBuffer> {
	const bytes = encoder.encode(`${DOMAIN}.${await tokenDigest(token)}.${payload}`);
	return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

/** Serialize and sign an entry for the given session token. */
export async function signSessionCache<TUser>(
	secret: string,
	token: string,
	entry: SessionCacheEntry<TUser>,
): Promise<string> {
	const payload = toBase64Url(encoder.encode(JSON.stringify(entry)));
	const sig = await crypto.subtle.sign(
		"HMAC",
		await hmacKey(secret),
		await message(payload, token),
	);
	return `${payload}.${toBase64Url(new Uint8Array(sig))}`;
}

/**
 * The entry when the cookie is signed for this token, is not older than `maxAgeMs` and has not
 * outlived the session; otherwise null. The HMAC check is constant time (`subtle.verify`).
 */
export async function verifySessionCache<TUser>(
	secret: string,
	token: string,
	raw: string,
	maxAgeMs: number,
	now: number = Date.now(),
): Promise<SessionCacheEntry<TUser> | null> {
	if (!secret || !token) return null;
	const dot = raw.indexOf(".");
	if (dot < 1 || raw.indexOf(".", dot + 1) !== -1) return null;
	const payload = raw.slice(0, dot);
	const sig = fromBase64Url(raw.slice(dot + 1));
	if (!sig) return null;
	const ok = await crypto.subtle.verify(
		"HMAC",
		await hmacKey(secret),
		sig as BufferSource,
		await message(payload, token),
	);
	if (!ok) return null;
	const bytes = fromBase64Url(payload);
	if (!bytes) return null;
	try {
		const entry = JSON.parse(new TextDecoder().decode(bytes)) as SessionCacheEntry<TUser>;
		if (typeof entry.stampedAt !== "number" || now - entry.stampedAt > maxAgeMs) return null;
		if (entry.expiresAt && new Date(entry.expiresAt).getTime() <= now) return null;
		return entry;
	} catch {
		return null;
	}
}
