/** Turns the `Set-Cookie` values a refresh writes into what framework cookie APIs take. */

import type { PageCookie } from "./types.js";

const decode = (value: string): string => {
	try {
		return decodeURIComponent(value);
	} catch {
		return value;
	}
};

/** Reads a header written by `serializeCookie`, which is the only source here. */
export function parseSetCookie(header: string): PageCookie {
	const [pair = "", ...attributes] = header.split("; ");
	const at = pair.indexOf("=");
	const found = new Map(
		attributes.map((attribute) => {
			const [key = "", ...rest] = attribute.split("=");
			return [key.toLowerCase(), rest.join("=")] as const;
		}),
	);
	const expires = found.get("expires");
	const maxAge = found.get("max-age");
	const domain = found.get("domain");
	const sameSite = found.get("samesite")?.toLowerCase();
	return {
		name: pair.slice(0, at),
		value: decode(pair.slice(at + 1)),
		path: found.get("path") ?? "/",
		...(domain && { domain }),
		...(expires && { expires: new Date(expires) }),
		...(maxAge !== undefined && { maxAge: Number(maxAge) }),
		httpOnly: found.has("httponly"),
		secure: found.has("secure"),
		sameSite: sameSite === "strict" || sameSite === "none" ? sameSite : "lax",
	};
}

/** The request's `Cookie` header as the browser would send it after applying `cookies`. */
export function cookieHeaderAfter(request: Request, cookies: readonly PageCookie[]): string {
	const header = request.headers.get("cookie") ?? "";
	if (cookies.length === 0) return header;
	const changed = new Set(cookies.map((c) => c.name));
	const kept = header
		.split(";")
		.map((part) => part.trim())
		.filter((part) => part && !changed.has(part.split("=", 1)[0] ?? ""));
	const added = cookies
		.filter((c) => c.value && c.maxAge !== 0)
		.map((c) => `${c.name}=${encodeURIComponent(c.value)}`);
	return [...kept, ...added].join("; ");
}
