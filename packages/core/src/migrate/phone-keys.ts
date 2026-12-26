import { heldPhone } from "../auth/phone-format.js";
import type { PhoneKeys } from "./types.js";

/** `metadata` with its phone keys replaced by `keys`, or null when nothing should change. */
export function withPhoneKeys(
	metadata: Record<string, unknown>,
	keys: PhoneKeys,
): Record<string, unknown> | null {
	// A verified number is the account's sign-in key: an export, maybe an old one, never replaces it.
	if (typeof metadata.verifiedPhone === "string") return null;
	const { phone, unconfirmedPhone, ...rest } = metadata;
	const next: Record<string, unknown> = keys.verifiedPhone
		? { phone: keys.verifiedPhone, verifiedPhone: keys.verifiedPhone }
		: { unconfirmedPhone: keys.unconfirmedPhone };
	const same =
		phone === next.phone &&
		next.verifiedPhone === undefined &&
		unconfirmedPhone === next.unconfirmedPhone;
	return same ? null : { ...rest, ...next };
}

/**
 * The number a row signs in with, to carry over when an import replaces its metadata. A native
 * `phone` becomes verified here, since the new import keys would otherwise stop it being trusted.
 */
export function keptPhoneKeys(
	source: string | null,
	metadata: Record<string, unknown> | null | undefined,
): PhoneKeys & { phone?: string } {
	const kept = heldPhone(source, metadata ?? null);
	return kept ? { phone: kept, verifiedPhone: kept } : {};
}

/** `{ nativePhone }` for a row whose sign-in number an adopting import would have to verify. */
export function nativePhoneOf(
	source: string | null,
	metadata: Record<string, unknown> | null,
): { nativePhone?: string } {
	const held = metadata?.verifiedPhone === undefined ? heldPhone(source, metadata) : null;
	return held ? { nativePhone: held } : {};
}
