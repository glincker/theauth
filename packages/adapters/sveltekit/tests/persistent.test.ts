import { describe, expect, it } from "vitest";
import type { Call } from "../../test-support/persistent.js";
import {
	expectPageGate,
	expectRoutes,
	ORIGIN,
	persistentAuth,
	userSeen,
} from "../../test-support/persistent.js";
import { refreshPageSession, theAuthSvelteKit } from "../src/index.js";

const toRequest = (call: Call) =>
	new Request(`${ORIGIN}${call.path}`, {
		method: call.method,
		headers: call.headers,
		...(call.body && { body: call.body }),
	});

const sentOf = async (response: Response) => ({
	status: response.status,
	setCookies: response.headers.getSetCookie(),
	text: await response.text(),
});

/** Stands in for the framework's cookie jar and collects what was set. */
function cookieApi() {
	const headers: string[] = [];
	return {
		headers,
		set(name: string, value: string, options: { path: string }) {
			expect(options.path).toBe("/");
			headers.push(`${name}=${encodeURIComponent(value)}; Path=${options.path}`);
		},
	};
}

async function setup() {
	const auth = await persistentAuth();
	const handlers = theAuthSvelteKit(auth);
	const run = async (call: Call) => {
		const handler = handlers[call.method as keyof typeof handlers];
		return sentOf((await handler({ request: toRequest(call) } as never)) as Response);
	};
	const visit = async (call: Pick<Call, "method" | "headers">) => {
		const cookies = cookieApi();
		const event = { request: toRequest({ ...call, path: "/page" }), cookies };
		const gate = await refreshPageSession(auth, event as never);
		const userId = await userSeen(auth, gate.cookieHeader);
		return { status: 200, text: "", setCookies: cookies.headers, userId };
	};
	return { run, visit };
}

describe("sveltekit persistent sessions", () => {
	it("passes remember cookies through and serves the refresh and device routes", async () => {
		await expectRoutes((await setup()).run);
	});

	it("refreshes in a page gate", async () => {
		const { run, visit } = await setup();
		await expectPageGate(run, visit);
	});
});
