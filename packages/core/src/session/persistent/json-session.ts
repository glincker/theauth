/** Sign-in routes that answer with the session token in the body, and which requests may rely on that. */

import type { PluginEndpoint } from "../../plugin/types.js";
import { isJsonRequest } from "./intent.js";
import type { PersistWeb } from "./web.js";
import { strictOriginAllowed } from "./web.js";

const ONE_TAP = "/auth/one-tap/callback";

const JSON_SIGN_INS = new Set([
	"/auth/username/sign-in",
	"/auth/username/sign-up",
	"/auth/magic-link/verify",
	"/auth/email-otp/verify",
	"/auth/otp/verify",
	"/auth/phone/verify",
	"/auth/oauth/mobile/exchange",
	ONE_TAP,
]);

const record = (value: unknown): Record<string, unknown> =>
	typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};

export async function bodySessionToken(
	endpoint: Pick<PluginEndpoint, "path">,
	response: Response,
): Promise<string | null> {
	if (!response.ok || !JSON_SIGN_INS.has(endpoint.path)) return null;
	const body: unknown = await response
		.clone()
		.json()
		.catch(() => null);
	const token = record(record(body).session).token ?? record(record(body).data).token;
	return typeof token === "string" && token ? token : null;
}

/**
 * False when another site could have made a browser send this. There is no session cookie to
 * protect these answers, so a remember cookie must not be planted that way.
 */
export function ownRequest(
	web: PersistWeb,
	endpoint: Pick<PluginEndpoint, "path">,
	request: Request,
): boolean {
	if (request.method === "GET") return strictOriginAllowed(web, request);
	// One Tap posts a form, and its handler checks a double submit token before answering.
	return endpoint.path === ONE_TAP || isJsonRequest(request);
}
