/** Wraps sign-in endpoints: after the handler, a new session is remembered when asked. */

import type { PluginEndpoint } from "../../plugin/types.js";
import { parseCookies } from "../cookie.js";
import type { RequestFields } from "./choice.js";
import { bodyFields, explicitChoice } from "./choice.js";
import { revokeFamily } from "./context.js";
import { grantRemember } from "./grant.js";
import { isContinuation, isFlowStart, issuedFlow, maySetIntent, presentedFlow } from "./intent.js";
import { bodySessionToken, ownRequest } from "./json-session.js";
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
	["/auth/username/sign-up", "signup"],
	["/auth/username/sign-in", "password"],
	["/auth/magic-link/", "magic_link"],
	["/auth/email-otp/", "email_code"],
	["/auth/otp/", "email_code"],
	["/auth/passkey/", "passkey"],
	["/auth/oauth/", "oauth"],
	["/auth/one-tap/", "oauth"],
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
function basePathOf(request: Request, endpoint: Route): string {
	const parts = new URL(request.url).pathname.replace(/\/$/, "").split("/");
	return parts.slice(0, parts.length - (endpoint.path.split("/").length - 1)).join("/");
}

type Route = Pick<PluginEndpoint, "path">;

interface Captured {
	endpoint: Route;
	request: Request;
	fields: RequestFields;
	response: Response;
	explicit: boolean | undefined;
	trustedOrigins: readonly string[] | undefined;
}

/** A response without a session: set, move or drop the intent for the rest of the flow. */
async function intentCookies(web: PersistWeb, captured: Captured): Promise<string[]> {
	const { endpoint, request, fields, response, explicit } = captured;
	const basePath = basePathOf(request, endpoint);
	const set = async (flow: string) => [await intentCookie(web, request, basePath, flow)];
	const clear = () => [clearIntentCookie(web, request, basePath)];
	if (explicit === false) return clear();
	const ok = response.status < 400;
	const presented = presentedFlow(endpoint, request, fields);
	if (explicit === true && ok && maySetIntent(endpoint, request)) {
		return set((await issuedFlow(endpoint, response, fields)) || presented);
	}
	// Whatever a new flow did not ask for belongs to an earlier one, maybe of another person.
	if (isFlowStart(endpoint.path)) {
		return readCookie(request, web.ctx.config.intentCookieName) ? clear() : [];
	}
	if (!ok || !isContinuation(endpoint.path)) return [];
	// A further step of the same sign-in hands out a new id, so the intent moves with it.
	const next = await issuedFlow(endpoint, response, fields);
	return next && next !== presented && (await intentValid(web, request, presented))
		? set(next)
		: [];
}

/** Whether an earlier step of this sign-in, in this browser, asked to be remembered. */
const askedEarlier = async (web: PersistWeb, { endpoint, request, fields }: Captured) =>
	isContinuation(endpoint.path) &&
	(await intentValid(web, request, presentedFlow(endpoint, request, fields)));

async function rememberCookies(web: PersistWeb, captured: Captured): Promise<string[]> {
	const { endpoint, request, response } = captured;
	let { explicit } = captured;
	let token = newSessionToken(web, request, response);
	if (!token) {
		token = await bodySessionToken(endpoint, response);
		if (!token) return intentCookies(web, captured);
		if (!ownRequest(web, endpoint, request, captured.trustedOrigins)) {
			// A link opened from an email still counts, but only on what this browser asked before.
			const opened = request.method === "GET" && explicit !== false;
			if (!opened || !(await askedEarlier(web, captured))) return [];
			explicit = undefined;
		}
	}
	const clear = () => clearIntentCookie(web, request, basePathOf(request, endpoint));
	// Only a later step of a flow may rely on what its start asked for.
	const wanted = explicit ?? (await askedEarlier(web, captured));
	const method = METHOD_BY_PATH.find(([path]) => endpoint.path.includes(path))?.[1];
	// A sign-in that cannot be remembered still succeeds, without the cookie.
	const grant = wanted
		? await grantRemember(web, token, { request, ...(method && { method }) })
		: null;
	const replaced = await endReplacedDevice(web, request);
	if (grant?.success) return [grant.data.setCookie, clear()];
	const stale =
		wanted || explicit === false || readCookie(request, web.ctx.config.intentCookieName);
	return [...(replaced ? [clearRememberCookie(web, request)] : []), ...(stale ? [clear()] : [])];
}

/** A new sign-in replaces the device this browser still remembered, whoever it belonged to. */
async function endReplacedDevice(web: PersistWeb, request: Request): Promise<boolean> {
	const prior = rememberTokenOf(web, request);
	if (!prior) return false;
	const family = await verifyToken(web.ctx, prior);
	if (family) await revokeFamily(web.ctx, family.id, "replaced");
	return true;
}

/** Runs a handler, then adds the remember cookies its answer calls for. */
export async function captureResponse<T extends Response | null>(
	web: PersistWeb,
	endpoint: Route,
	request: Request,
	run: () => Promise<T>,
	trustedOrigins?: readonly string[],
): Promise<T | Response> {
	const fields = await bodyFields(request);
	const explicit = explicitChoice(request, fields);
	const response = await run();
	if (!response) return response;
	try {
		const captured = { endpoint, request, fields, response, explicit, trustedOrigins };
		return withCookies(response, await rememberCookies(web, captured));
	} catch (error) {
		web.ctx.logger.warn("theauth: remember capture failed", {
			error: error instanceof Error ? error.message : String(error),
		});
		return response;
	}
}

export function captureRemember(web: PersistWeb, endpoint: PluginEndpoint): PluginEndpoint {
	return {
		...endpoint,
		handler: (request, context) => {
			const run = () => endpoint.handler(request, context);
			return captureResponse(web, endpoint, request, run, context.trustedOrigins);
		},
	};
}
