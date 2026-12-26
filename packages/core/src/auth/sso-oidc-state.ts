/** Single-use OIDC state, stored server side and tied to one browser and connection. */

import { randomBytesHex } from "../crypto/web-crypto.js";
import type { Database } from "../db/database.js";
import { buildSetCookie, getCookie } from "../plugin/helpers.js";
import { createOneTimeTokenModule } from "./one-time-token.js";
import { stateCookieName } from "./state-cookie.js";

const PREFIX = "theauth_sso_oidc_";
const identifierFor = (connectionId: string) => `sso-oidc:${connectionId}`;

export function createOidcStateFlow(db: Database, ttlSeconds: number) {
	const tokens = createOneTimeTokenModule({}, db);
	return {
		async issue(connectionId: string, appState?: string) {
			const nonce = randomBytesHex(16);
			const made = await tokens.createToken({
				purpose: "custom",
				identifier: identifierFor(connectionId),
				metadata: { nonce, ...(appState !== undefined && { appState }) },
				ttlSeconds,
			});
			if (!made.success) throw new Error("Could not start the SSO sign-in");
			return { state: made.data.token, nonce };
		},

		cookie(state: string, secure: boolean): string {
			return buildSetCookie(stateCookieName(PREFIX, state), "1", ttlSeconds, "/", secure);
		},

		/** Null unless this browser holds the cookie and the state is unused and for this connection. */
		async consume(request: Request, connectionId: string, state: string | null) {
			if (!state || getCookie(request, stateCookieName(PREFIX, state)) === null) return null;
			const used = await tokens.validateToken(state, "custom");
			if (!used.success || used.data.identifier !== identifierFor(connectionId)) return null;
			const { nonce, appState } = used.data.metadata ?? {};
			if (typeof nonce !== "string") return null;
			return { nonce, appState: typeof appState === "string" ? appState : undefined };
		},
	};
}

export type OidcStateFlow = ReturnType<typeof createOidcStateFlow>;
