/** Adds the "+" to an all-digit number: Supabase stores phones without it. */
export function withPlus(phone: string): string {
	return /^\d+$/.test(phone) ? `+${phone}` : phone;
}

/** True for a row an import wrote: its `phone` was not necessarily confirmed. */
export function isImportedRow(
	source: string | null,
	metadata: Record<string, unknown> | null,
): boolean {
	return (
		source === "supabase" ||
		metadata?.user_metadata !== undefined ||
		metadata?.app_metadata !== undefined
	);
}

/** The number a row signs in with, without trusting imported ones. */
export function heldPhone(
	source: string | null,
	metadata: Record<string, unknown> | null,
): string | null {
	const held =
		metadata?.verifiedPhone ?? (isImportedRow(source, metadata) ? undefined : metadata?.phone);
	return typeof held === "string" ? held : null;
}
