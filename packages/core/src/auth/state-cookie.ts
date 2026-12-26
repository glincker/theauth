/** One cookie per flow, so sign-ins in parallel tabs do not overwrite each other. */
export function stateCookieName(prefix: string, state: string): string {
	// `state` can come from the query string and the name is used in a pattern.
	return `${prefix}${state.replace(/[^A-Za-z0-9_-]/g, "")}`;
}

/** Name prefix of the cookie that ties a SAML sign-in to the browser that started it. */
export const SAML_COOKIE_PREFIX = "theauth_sso_saml_";
