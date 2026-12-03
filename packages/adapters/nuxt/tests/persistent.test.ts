import { createApp, defineEventHandler, getRequestHeader, toWebHandler } from "h3";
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
import { refreshPageSession, theAuthNuxt } from "../src/index.js";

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
	const app = createApp();
	app.use(BASE_PATH, theAuthNuxt(auth, { basePath: BASE_PATH }));
	app.use(
		"/page",
		defineEventHandler(async (event) => {
			await refreshPageSession(auth, event);
			return { userId: await userSeen(auth, getRequestHeader(event, "cookie") ?? "") };
		}),
	);
	const handle = toWebHandler(app);
	const run = async (call: Call) =>
		sentOf(await handle(toRequest({ ...call, headers: { host: "app.test", ...call.headers } })));
	const visit = async (call: Pick<Call, "method" | "headers">) => {
		const sent = await run({ ...call, path: "/page" });
		return { ...sent, userId: JSON.parse(sent.text).userId as string | null };
	};
	return { run, visit };
}

describe("nuxt persistent sessions", () => {
	it("passes remember cookies through and serves the refresh and device routes", async () => {
		await expectRoutes((await setup()).run);
	});

	it("refreshes in a page gate", async () => {
		const { run, visit } = await setup();
		await expectPageGate(run, visit);
	});
});
