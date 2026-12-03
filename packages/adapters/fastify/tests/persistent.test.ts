import fastify from "fastify";
import { describe, it } from "vitest";
import type { Call, Sent } from "../../test-support/persistent.js";
import {
	BASE_PATH,
	expectPageGate,
	expectRoutes,
	persistentAuth,
	userSeen,
} from "../../test-support/persistent.js";
import { refreshPageSession, theAuthFastify } from "../src/index.js";

async function setup() {
	const auth = await persistentAuth();
	const app = fastify();
	await app.register(theAuthFastify(auth), { prefix: BASE_PATH });
	app.get("/page", async (request, reply) => {
		await refreshPageSession(auth, request, reply);
		return { userId: await userSeen(auth, request.headers.cookie ?? "") };
	});
	const run = async (call: Call): Promise<Sent> => {
		const res = await app.inject({
			method: call.method as "GET",
			url: call.path,
			headers: { host: "app.test", ...call.headers },
			...(call.body && { payload: call.body }),
		});
		const cookies = res.headers["set-cookie"] ?? [];
		return { status: res.statusCode, setCookies: [cookies].flat() as string[], text: res.body };
	};
	const visit = async (call: Pick<Call, "method" | "headers">) => {
		const sent = await run({ ...call, path: "/page" });
		return { ...sent, userId: JSON.parse(sent.text).userId as string | null };
	};
	return { run, visit };
}

describe("fastify persistent sessions", () => {
	it("passes remember cookies through and serves the refresh and device routes", async () => {
		await expectRoutes((await setup()).run);
	});

	it("refreshes in a page gate", async () => {
		const { run, visit } = await setup();
		await expectPageGate(run, visit);
	});
});
