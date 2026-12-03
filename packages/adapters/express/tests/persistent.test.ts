import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import type { Call, Sent } from "../../test-support/persistent.js";
import {
	BASE_PATH,
	expectPageGate,
	expectRoutes,
	persistentAuth,
	userSeen,
} from "../../test-support/persistent.js";
import { refreshPageSession, theAuthExpress } from "../src/index.js";

async function setup(persistent = true) {
	const auth = await persistentAuth(persistent);
	const app = express();
	app.use(express.json());
	app.use(BASE_PATH, theAuthExpress(auth));
	app.all("/page", async (req, res, next) => {
		try {
			await refreshPageSession(auth, req, res);
			res.json({ userId: await userSeen(auth, req.headers.cookie ?? ""), body: req.body });
		} catch (error) {
			next(error);
		}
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
		const userId = sent.status === 200 ? (JSON.parse(sent.text).userId as string | null) : null;
		return { ...sent, userId };
	};
	return { app, run, visit };
}

describe("express persistent sessions", () => {
	it("passes remember cookies through and serves the refresh and device routes", async () => {
		await expectRoutes((await setup()).run);
	});

	it("refreshes in a page gate", async () => {
		const { run, visit } = await setup();
		await expectPageGate(run, visit);
	});

	it("leaves a posted body for the route", async () => {
		const { app } = await setup();
		const res = await request(app).post("/page").set("origin", "http://app.test").send({ a: 1 });
		expect(res.body).toEqual({ userId: null, body: { a: 1 } });
	});

	it("says so when persistent sessions are off", async () => {
		const { visit } = await setup(false);
		const gated = await visit({ method: "GET", headers: {} });
		expect(gated.status).toBe(500);
		expect(gated.text).toContain("auth.session.persistent");
	});
});
