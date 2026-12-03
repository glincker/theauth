import { describe, it } from "vitest";
import type { Call } from "../../test-support/persistent.js";
import {
	expectPageGate,
	expectRoutes,
	ORIGIN,
	persistentAuth,
	userSeen,
} from "../../test-support/persistent.js";
import { refreshPageSession, theAuthNextjs, withSessionCookies } from "../src/index.js";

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
	const handlers = theAuthNextjs(auth);
	const run = async (call: Call) =>
		sentOf(await handlers[call.method as keyof typeof handlers](toRequest(call)));
	const visit = async (call: Pick<Call, "method" | "headers">) => {
		const gate = await refreshPageSession(auth, toRequest({ ...call, path: "/page" }));
		const userId = await userSeen(auth, gate.cookieHeader);
		// A redirect has immutable headers, as middleware responses often do.
		const sent = await sentOf(withSessionCookies(Response.redirect(`${ORIGIN}/next`), gate));
		return { ...sent, status: 200, userId };
	};
	return { run, visit };
}

describe("nextjs persistent sessions", () => {
	it("passes remember cookies through and serves the refresh and device routes", async () => {
		await expectRoutes((await setup()).run);
	});

	it("refreshes in a page gate", async () => {
		const { run, visit } = await setup();
		await expectPageGate(run, visit);
	});
});
