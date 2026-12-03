/** Reads the bodies the session routes answer with. */
import type { StoreUser } from "./session-store.js";

export interface WireUser {
	id?: unknown;
	email?: unknown;
	username?: unknown;
	name?: unknown;
	image?: unknown;
}

export interface WireBody {
	user?: WireUser;
	session?: { token?: unknown; expiresAt?: unknown };
	token?: unknown;
	error?: unknown;
	verificationRequired?: unknown;
}

export const str = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);

export function toUser(raw: WireUser | undefined): StoreUser | null {
	const id = str(raw?.id);
	if (!raw || !id) return null;
	const username = str(raw.username);
	const email = str(raw.email) ?? (username?.includes("@") ? username : undefined);
	return { id, email, name: str(raw.name), image: str(raw.image) };
}

export function errorOf(body: WireBody | null, fallback: string): string {
	const e = body?.error;
	if (typeof e === "string" && e) return e;
	if (e && typeof e === "object" && "message" in e) {
		const m = (e as { message?: unknown }).message;
		if (typeof m === "string" && m) return m;
	}
	return fallback;
}

export function codeOf(body: WireBody | null): { code: string } | Record<string, never> {
	const e = body?.error;
	if (e && typeof e === "object" && "code" in e) {
		const c = (e as { code?: unknown }).code;
		if (typeof c === "string" && c) return { code: c };
	}
	return {};
}

export function isExpired(expiresAt: string | undefined): boolean {
	if (!expiresAt) return false;
	const t = Date.parse(expiresAt);
	return Number.isFinite(t) && t <= Date.now();
}
