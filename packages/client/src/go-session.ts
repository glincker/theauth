/** Persistent sessions for the theauth-go client: one refresh and retry on `session_expired`. */

import type { TheAuthGoClientOptions } from "./go-types.js";
import { createSessionRefresher } from "./session-refresh.js";
import type { SessionStorageLike } from "./session-store.js";

function browserStorage(): SessionStorageLike | undefined {
	try {
		return typeof window === "undefined" ? undefined : window.localStorage;
	} catch {
		return undefined;
	}
}

/** Returns the fetch for one request. Bearer requests have no cookie session to refresh. */
export function createGoFetch(options: TheAuthGoClientOptions, prefix: string) {
	const plain: typeof fetch = (input, init) => (options.fetch ?? globalThis.fetch)(input, init);
	const refresher = createSessionRefresher({
		basePath: prefix,
		refreshPath: "/session/refresh",
		// The refresh request carries no headers of its own, so it gets the configured ones.
		fetch: (input, init) =>
			plain(
				input,
				init?.headers || !options.headers ? init : { ...init, headers: options.headers },
			),
		storage: options.storage ?? browserStorage(),
		...(options.tabs && { tabs: options.tabs }),
	});
	return (bearer: boolean): typeof fetch =>
		bearer || options.autoRefresh === false ? plain : refresher.fetch;
}
