/** Which routes start or continue a sign-in, and the flow id a remember intent is bound to. */

import type { PluginEndpoint } from "../../plugin/types.js";
import type { RequestFields } from "./choice.js";

type Route = Pick<PluginEndpoint, "path">;

/** Sign-in starts that browsers reach by navigation. Every other start must be a POST. */
const GET_STARTS = new Set(["/auth/oauth/authorize/:provider", "/auth/oauth-proxy/start"]);

const START =
	/(\/(sign-in|sign-up|start|login|nonce|send|send-code)|\/authenticate\/options|\/authorize\/:provider)$/;
const CONTINUATION =
	/(\/verify|\/oauth(-proxy)?\/callback(\/:provider)?|\/sign-in\/(two-factor|password-change)|\/mobile\/exchange)$/;
// The second factor code is requested in the middle of a sign-in.
const MID_FLOW = "/auth/2fa/otp/send";

export const isFlowStart = (path: string): boolean => path !== MID_FLOW && START.test(path);

export const isContinuation = (path: string): boolean => CONTINUATION.test(path);

export const isJsonRequest = (request: Request): boolean =>
	(request.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase() ===
	"application/json";

export function maySetIntent(endpoint: Route, request: Request): boolean {
	// A magic link carries no flow id, so only a preflighted request may ask on its behalf.
	if (endpoint.path === "/auth/magic-link/send") return isJsonRequest(request);
	return request.method === "POST" || GET_STARTS.has(endpoint.path);
}

const record = (value: unknown): RequestFields =>
	typeof value === "object" && value !== null ? (value as RequestFields) : {};

const text = (value: unknown): string => (typeof value === "string" ? value.trim() : "");

const identifier = (fields: RequestFields): string =>
	(text(fields.email) || text(fields.identifier) || text(fields.phoneNumber)).toLowerCase();

/** The challenge a WebAuthn assertion answers. */
function assertedChallenge(fields: RequestFields): string {
	const encoded = text(record(record(fields.response).response).clientDataJSON);
	if (!encoded) return "";
	try {
		const json: unknown = JSON.parse(atob(encoded.replace(/-/g, "+").replace(/_/g, "/")));
		return text(record(json).challenge);
	} catch {
		return "";
	}
}

/** The flow a request claims to continue, or "" for flows that carry no id (magic links). */
export function presentedFlow(endpoint: Route, request: Request, fields: RequestFields): string {
	return (
		new URL(request.url).searchParams.get("state") ||
		text(fields.state) ||
		text(fields.challenge) ||
		assertedChallenge(fields) ||
		(endpoint.path.endsWith("/verify") ? identifier(fields) : "")
	);
}

function redirectState(response: Response): string {
	const location = response.headers.get("location");
	if (!location) return "";
	try {
		return new URL(location).searchParams.get("state") ?? "";
	} catch {
		return "";
	}
}

async function responseChallenge(response: Response): Promise<string> {
	if (!(response.headers.get("content-type") ?? "").includes("application/json")) return "";
	const body: unknown = await response
		.clone()
		.json()
		.catch(() => null);
	return text(record(body).challenge);
}

/** The flow id this response hands out: OAuth state, a challenge, or where a code was sent. */
export async function issuedFlow(
	endpoint: Route,
	response: Response,
	fields: RequestFields,
): Promise<string> {
	const id = redirectState(response) || (await responseChallenge(response));
	if (id) return id;
	const sendsCode = /\/(send|send-code)$/.test(endpoint.path);
	return sendsCode && !endpoint.path.includes("magic-link") ? identifier(fields) : "";
}
