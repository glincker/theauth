import { describe, it } from "vitest";
import type { Call } from "../../test-support/persistent.js";
import {
	expectPageGate,
	expectRoutes,
	ORIGIN,
	persistentAuth,
	userSeen,
} from "../../test-support/persistent.js";
import { refreshPageSession, theAuthSolidStart, withSessionCookies } from "../src/index.js";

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

async function setup() {
	const auth = await persistentAuth();
	const handlers = theAuthSolidStart(auth);
	const run = async (call: Call) =>
		sentOf(await handlers[call.method as keyof typeof handlers]({ request: toRequest(call) }));
	const visit = async (call: Pick<Call, "method" | "headers">) => {
		const event = { request: toRequest({ ...call, path: "/page" }) };
		const gate = await refreshPageSession(auth, event);
		const userId = await userSeen(auth, gate.cookieHeader);
		return { ...(await sentOf(withSessionCookies(new Response("ok"), gate))), userId };
	};
	return { run, visit };
}

describe("solidstart persistent sessions", () => {
	it("passes remember cookies through and serves the refresh and device routes", async () => {
		await expectRoutes((await setup()).run);
	});

	it("refreshes in a page gate", async () => {
		const { run, visit } = await setup();
		await expectPageGate(run, visit);
	});
});
