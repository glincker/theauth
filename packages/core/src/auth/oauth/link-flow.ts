/**
 * Linking a provider account to a signed-in user. The identity comes from the provider's callback,
 * never from the client, and the callback must arrive in the browser that started the flow.
 */

import type { OneTimeTokenModule } from "../one-time-token.js";

export const LINK_COOKIE = "theauth_oauth_link";
export const OAUTH_LINK = "oauth-link:pending";
export const LINK_TTL_SECONDS = 600;

export function createLinkFlow(tokens: OneTimeTokenModule) {
	return {
		/** Remember who asked, and from which session. Returns the cookie value for their browser. */
		async begin(userId: string, state: string, sessionId?: string): Promise<string> {
			const made = await tokens.createToken({
				purpose: "custom",
				identifier: OAUTH_LINK,
				metadata: { userId, state, ...(sessionId && { sessionId }) },
				ttlSeconds: LINK_TTL_SECONDS,
			});
			if (!made.success) throw new Error("Could not start the account link");
			return made.data.token;
		},

		/** Consume the cookie value. Returns who started this state, or null. */
		async redeem(cookieValue: string | null, state: string) {
			if (!cookieValue) return null;
			const used = await tokens.validateToken(cookieValue, "custom");
			if (!used.success || used.data.identifier !== OAUTH_LINK) return null;
			const { userId, state: issued, sessionId } = used.data.metadata ?? {};
			if (issued !== state || typeof userId !== "string") return null;
			return { userId, sessionId: typeof sessionId === "string" ? sessionId : undefined };
		},
	};
}
