import express from "express";
import request from "supertest";
import { describe, it } from "vitest";
import type { Call, Sent } from "../../test-support/persistent.js";
import {
	BASE_PATH,
	expectPageGate,
	expectRoutes,
	persistentAuth,
	userSeen,
} from "../../test-support/persistent.js";
import { theAuthMiddleware } from "../src/adapter.js";
import { refreshPageSession } from "../src/page-session.js";

async function setup() {
	const auth = await persistentAuth();
	const app = express();
	app.use(express.json());
	app.use(BASE_PATH, theAuthMiddleware({ theauth: auth }));
	app.get("/page", async (req, res) => {
		await refreshPageSession(auth, req, res);
		res.json({ userId: await userSeen(auth, req.headers.cookie ?? "") });
	});
	const run = async (call: Call): Promise<Sent> => {
		const method = call.method.toLowerCase() as "get" | "post" | "patch" | "delete";
		const pending = request(app)
			[method](call.path)
			.set({ host: "app.test", ...call.headers });
		const res = await (call.body ? pending.send(call.body) : pending);
		const cookies: unknown = res.headers["set-cookie"];
		return { status: res.status, setCookies: (cookies ?? []) as string[], text: res.text };
	};
	const visit = async (call: Pick<Call, "method" | "headers">) => {
		const sent = await run({ ...call, path: "/page" });
		return { ...sent, userId: JSON.parse(sent.text).userId as string | null };
	};
	return { run, visit };
}

describe("nestjs persistent sessions", () => {
	it("passes remember cookies through and serves the refresh and device routes", async () => {
		await expectRoutes((await setup()).run);
	});

	it("refreshes in a page gate", async () => {
		const { run, visit } = await setup();
		await expectPageGate(run, visit);
	});
});
