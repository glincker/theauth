/** Canonical form for email addresses used as lookup keys. */
export function normalizeEmail(email: string): string {
	return email.trim().normalize("NFKC").toLowerCase();
}

/** Domains of the placeholder addresses theauth creates. A caller may never claim one. */
const INTERNAL_EMAIL_DOMAINS = ["phone.local", "username.local", "theauth.anonymous"];

export function isInternalEmail(email: string): boolean {
	const normalized = normalizeEmail(email);
	return INTERNAL_EMAIL_DOMAINS.some((domain) => normalized.endsWith(`@${domain}`));
}
