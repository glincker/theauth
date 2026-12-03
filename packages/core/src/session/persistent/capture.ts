/** Wraps sign-in endpoints: after the handler, a new session cookie is remembered when asked. */

import type { PluginEndpoint } from "../../plugin/types.js";
import { parseCookies } from "../cookie.js";
import { explicitChoice } from "./choice.js";
import { revokeFamily } from "./context.js";
import { grantRemember } from "./grant.js";
import { verifyToken } from "./manage.js";
import type { RememberMethod } from "./types.js";
import type { PersistWeb } from "./web.js";
import {
	clearIntentCookie,
	clearRememberCookie,
	intentCookie,
	intentValid,
	readCookie,
	rememberTokenOf,
	withCookies,
} from "./web.js";

const METHOD_BY_PATH: ReadonlyArray<readonly [string, RememberMethod]> = [
	["saml", "saml"],
	["/auth/email/sign-up", "signup"],
	["/auth/sign-in/two-factor", "mfa"],
	["/auth/sign-in/password-change", "password"],
	["/auth/email/sign-in", "password"],
	["/auth/magic-link/", "magic_link"],
	["/auth/email-otp/", "email_code"],
	["/auth/passkey/", "passkey"],
	["/auth/oauth/", "oauth"],
	["/auth/phone/", "phone"],
];

/** The value of a session cookie this response newly sets, ignoring deletions. */
function newSessionToken(web: PersistWeb, request: Request, response: Response): string | null {
	const current = readCookie(request, web.sessionCookieName);
	for (const header of response.headers.getSetCookie()) {
		const pair = header.split(";", 1)[0] ?? "";
		if (!pair.startsWith(`${web.sessionCookieName}=`)) continue;
		const value = parseCookies(pair)[web.sessionCookieName];
		if (value && value !== current && !/;\s*max-age=0(;|$)/i.test(header)) return value;
	}
	return null;
}

/** The mount prefix, so the intent cookie is only sent back to the auth routes. */
function basePathOf(request: Request, endpoint: PluginEndpoint): string {
	const parts = new URL(request.url).pathname.replace(/\/$/, "").split("/");
	return parts.slice(0, parts.length - (endpoint.path.split("/").length - 1)).join("/");
}

async function rememberCookies(
	web: PersistWeb,
	endpoint: PluginEndpoint,
	request: Request,
	response: Response,
	explicit: boolean | undefined,
): Promise<string[]> {
	const basePath = basePathOf(request, endpoint);
	const clear = () => clearIntentCookie(web, request, basePath);
	const token = newSessionToken(web, request, response);
	if (!token) {
		if (explicit === false) return [clear()];
		return explicit === true && response.status < 400
			? [await intentCookie(web, request, basePath)]
			: [];
	}
	const wanted = explicit ?? (await intentValid(web, request));
	const method = METHOD_BY_PATH.find(([path]) => endpoint.path.includes(path))?.[1];
	// A sign-in that cannot be remembered still succeeds, without the cookie.
	const grant = wanted
		? await grantRemember(web, token, { request, ...(method && { method }) })
		: null;
	const replaced = await endReplacedDevice(web, request);
	if (grant?.success) return [grant.data.setCookie, clear()];
	return [
		...(replaced ? [clearRememberCookie(web, request)] : []),
		...(wanted || explicit === false ? [clear()] : []),
	];
}

/** A new sign-in replaces the device this browser still remembered, whoever it belonged to. */
async function endReplacedDevice(web: PersistWeb, request: Request): Promise<boolean> {
	const prior = rememberTokenOf(web, request);
	if (!prior) return false;
	const family = await verifyToken(web.ctx, prior);
	if (family) await revokeFamily(web.ctx, family.id, "replaced");
	return true;
}

export function captureRemember(web: PersistWeb, endpoint: PluginEndpoint): PluginEndpoint {
	return {
		...endpoint,
		async handler(request, context) {
			const explicit = await explicitChoice(request);
			const response = await endpoint.handler(request, context);
			try {
				return withCookies(
					response,
					await rememberCookies(web, endpoint, request, response, explicit),
				);
			} catch (error) {
				web.ctx.logger.warn("theauth: remember capture failed", {
					error: error instanceof Error ? error.message : String(error),
				});
				return response;
			}
		},
	};
}
