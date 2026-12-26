import { describe, expect, it } from "vitest";
import { createRequestUserResolver } from "../src/auth/request-user.js";
import type { SignInGateError } from "../src/auth/sign-in-gate.js";
import { createSignInGate } from "../src/auth/sign-in-gate.js";
import { createTotpModule } from "../src/auth/totp.js";
import { twoFactor } from "../src/auth/totp-plugin.js";
import { users } from "../src/db/schema.js";
import { memoryStorage } from "../src/storage/memory.js";
import { createTheAuth } from "../src/theauth.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";
import { totpCode } from "./totp-code.js";

const WRONG = "not-a-code";

type Post = (path: string, body: unknown) => Promise<Response | null>;

async function headless() {
	const fx = await sessionFixture(["user", "other"]);
	const totp = createTotpModule({}, fx.db, {
		resolveUser: createRequestUserResolver(fx.db, fx.sessions, null),
	});
	const call = fx.caller(totp.handleRequest);
	const token = await fx.tokenFor("user");
	const otherToken = await fx.tokenFor("other");
	const post: Post = (path, body) => call("POST", path, body, token);
	const postOther: Post = (path, body) => call("POST", path, body, otherToken);
	return { totp, post, postOther, setupPath: "/auth/2fa/setup" };
}

async function plugin() {
	const theauth = await createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		auth: { session: { secret: TEST_SESSION_SECRET } },
		plugins: [twoFactor()],
	});
	const now = new Date();
	const tokens: Record<string, string> = {};
	for (const id of ["user", "other"]) {
		await theauth.db
			.insert(users)
			.values({ id, email: `${id}@example.com`, createdAt: now, updatedAt: now });
		tokens[id] = (await theauth.auth.session?.create(id))?.token ?? "";
	}
	const as =
		(id: string): Post =>
		(path, body) =>
			theauth.plugins.handleRequest(
				new Request(`http://localhost${path}`, {
					method: "POST",
					headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokens[id]}` },
					body: JSON.stringify(body),
				}),
			);
	const totp = createTotpModule({}, theauth.db);
	return { totp, post: as("user"), postOther: as("other"), setupPath: "/auth/2fa/enroll" };
}

describe.each([
	["headless handler", headless],
	["twoFactor plugin", plugin],
])("TOTP code guesses over the %s", (_name, build) => {
	async function enabled() {
		const fx = await build();
		const record = await fx.totp.setup("user");
		await fx.totp.enable("user", await totpCode(record.secret, 30));
		return { ...fx, record };
	}

	async function spend(post: Post, path: string, times: number) {
		for (let i = 0; i < times; i++) {
			const res = await post(path, { code: WRONG });
			expect(res?.status, `${path} attempt ${i + 1}`).not.toBe(429);
		}
	}

	it.each([
		"verify",
		"disable",
		"backup-codes",
		"setup",
	])("stops guessing on %s, even with the right code", async (route) => {
		const { post, record, setupPath, totp } = await enabled();
		const path = route === "setup" ? setupPath : `/auth/2fa/${route}`;
		await spend(post, path, 5);
		const res = await post(path, { code: await totpCode(record.secret) });
		expect(res?.status).toBe(429);
		expect(Number(res?.headers.get("Retry-After"))).toBeGreaterThan(0);
		expect(await totp.isEnabled("user")).toBe(true);
	});

	it("shares one budget across the routes of a user", async () => {
		const { post, setupPath } = await enabled();
		await spend(post, "/auth/2fa/verify", 2);
		await spend(post, "/auth/2fa/disable", 2);
		await spend(post, setupPath, 1);
		expect((await post("/auth/2fa/backup-codes", { code: WRONG }))?.status).toBe(429);
	});

	it("holds when guesses arrive in parallel", async () => {
		const { post } = await enabled();
		const results = await Promise.all(
			Array.from({ length: 20 }, () => post("/auth/2fa/verify", { code: WRONG })),
		);
		expect(results.filter((r) => r?.status !== 429)).toHaveLength(5);
	});

	it("does not spend another user's budget", async () => {
		const { post, postOther } = await enabled();
		await spend(post, "/auth/2fa/verify", 5);
		expect((await postOther("/auth/2fa/verify", { code: WRONG }))?.status).not.toBe(429);
	});

	it("clears the count after a correct code", async () => {
		const { post, record } = await enabled();
		await spend(post, "/auth/2fa/verify", 4);
		expect((await post("/auth/2fa/verify", { code: await totpCode(record.secret) }))?.status).toBe(
			200,
		);
		await spend(post, "/auth/2fa/verify", 5);
	});

	it("does not count a refused enrolment that sent no code", async () => {
		const { post, setupPath, record } = await enabled();
		for (let i = 0; i < 8; i++) expect((await post(setupPath, {}))?.status).toBe(403);
		const res = await post("/auth/2fa/verify", { code: await totpCode(record.secret) });
		expect(res?.status).toBe(200);
	});
});

describe("TOTP guess budget", () => {
	it("covers the headless enable route, which also accepts a current code", async () => {
		const { totp, post } = await headless();
		const record = await totp.setup("user");
		await totp.enable("user", await totpCode(record.secret, 30));
		for (let i = 0; i < 5; i++) await post("/auth/2fa/enable", { code: WRONG });
		expect((await post("/auth/2fa/enable", { code: WRONG }))?.status).toBe(429);
	});

	it("is configurable", async () => {
		const fx = await sessionFixture(["user"]);
		const totp = createTotpModule({ attemptLimit: { max: 1, window: 60 } }, fx.db, {
			resolveUser: createRequestUserResolver(fx.db, fx.sessions, null),
		});
		const call = fx.caller(totp.handleRequest);
		const token = await fx.tokenFor("user");
		await call("POST", "/auth/2fa/verify", { code: WRONG }, token);
		const res = await call("POST", "/auth/2fa/verify", { code: WRONG }, token);
		expect(res?.status).toBe(429);
	});

	it("bounds sign-in challenges, however many are issued", async () => {
		const fx = await sessionFixture(["user"]);
		const totp = createTotpModule({}, fx.db);
		const record = await totp.setup("user");
		await totp.enable("user", await totpCode(record.secret, 30));
		const gate = createSignInGate({
			db: fx.db,
			config: { require2faFor: ["password"] },
			attemptStorage: memoryStorage(),
		});
		const attempt = async (code: string) => {
			const decision = await gate.evaluate({ userId: "user", method: "password" });
			if (decision.action !== "two_factor_required") throw new Error(decision.action);
			return gate.completeTwoFactor({ challenge: decision.challenge, code });
		};
		for (let i = 0; i < 5; i++) expect((await attempt(WRONG)).ok).toBe(false);
		expect(await attempt(await totpCode(record.secret))).toEqual({
			ok: false,
			reason: "too_many_attempts",
		});
	});

	it("is shared by the sign-in gate and the handler of one instance", async () => {
		const theauth = await createTheAuth({
			database: { provider: "sqlite", url: ":memory:" },
			auth: { session: { secret: TEST_SESSION_SECRET } },
			totp: {},
			username: {},
			signInGate: { require2faFor: ["password"] },
		});
		const credentials = { username: "user", password: "correct horse battery" };
		const signedUp = await theauth.username?.signUp(credentials);
		const userId = signedUp?.user.id ?? "";
		const record = await theauth.totp?.setup(userId);
		await theauth.totp?.enable(userId, await totpCode(record?.secret ?? "", 30));
		const token = signedUp?.session.token;
		const request = (path: string, body: unknown, bearer?: string) =>
			new Request(`http://localhost${path}`, {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
				},
				body: JSON.stringify(body),
			});
		const verify = () =>
			theauth.totp?.handleRequest(request("/auth/2fa/verify", { code: WRONG }, token));
		for (let i = 0; i < 3; i++) await verify();
		for (let i = 0; i < 2; i++) {
			const gated = await theauth.username?.signIn(credentials).catch((err: unknown) => err);
			const { challenge } = (gated as SignInGateError).decision as { challenge: string };
			await theauth.plugins.handleRequest(
				request("/auth/sign-in/two-factor", { challenge, code: WRONG }),
			);
		}
		expect((await verify())?.status).toBe(429);
	});
});
