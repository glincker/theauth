/** One cookie per flow, so sign-ins in parallel tabs do not overwrite each other. */
export function stateCookieName(prefix: string, state: string): string {
	// `state` can come from the query string and the name is used in a pattern.
	return `${prefix}${state.replace(/[^A-Za-z0-9_-]/g, "")}`;
}
