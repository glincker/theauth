import { Hono } from "hono";
import { describe, it } from "vitest";
import type { Call } from "../../test-support/persistent.js";
import {
	BASE_PATH,
	expectPageGate,
	expectRoutes,
	ORIGIN,
	persistentAuth,
	userSeen,
} from "../../test-support/persistent.js";
import { refreshPageSession, theAuthHono } from "../src/index.js";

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
	const app = new Hono();
	app.route(BASE_PATH, theAuthHono(auth));
	app.get("/page", async (c) => {
		const gate = await refreshPageSession(auth, c);
		return c.json({ userId: await userSeen(auth, gate.cookieHeader) });
	});
	const run = async (call: Call) => sentOf(await app.request(toRequest(call)));
	const visit = async (call: Pick<Call, "method" | "headers">) => {
		const sent = await run({ ...call, path: "/page" });
		return { ...sent, userId: JSON.parse(sent.text).userId as string | null };
	};
	return { run, visit };
}

describe("hono persistent sessions", () => {
	it("passes remember cookies through and serves the refresh and device routes", async () => {
		await expectRoutes((await setup()).run);
	});

	it("refreshes in a page gate", async () => {
		const { run, visit } = await setup();
		await expectPageGate(run, visit);
	});
});
