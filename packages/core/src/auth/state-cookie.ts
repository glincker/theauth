/** One cookie per flow, so sign-ins in parallel tabs do not overwrite each other. */
export function stateCookieName(prefix: string, state: string): string {
	// `state` can come from the query string and the name is used in a pattern.
	return `${prefix}${state.replace(/[^A-Za-z0-9_-]/g, "")}`;
}

/** Ties a SAML sign-in to the browser that started it. __Host- stops a sibling subdomain planting one. */
export const SAML_COOKIE_PREFIX = "__Host-theauth_sso_saml_";
