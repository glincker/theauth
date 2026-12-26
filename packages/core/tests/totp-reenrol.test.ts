import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { createRequestUserResolver } from "../src/auth/request-user.js";
import { createTotpModule } from "../src/auth/totp.js";
import { twoFactor } from "../src/auth/totp-plugin.js";
import { totpRecords, users } from "../src/db/schema.js";
import { createTheAuth } from "../src/theauth.js";
import { sessionFixture, TEST_SESSION_SECRET } from "./session-fixture.js";
import { totpCode } from "./totp-code.js";

type Call = (path: string, body: unknown) => Promise<Response | null>;

async function headless() {
	const fx = await sessionFixture(["user"]);
	const totp = createTotpModule({}, fx.db, {
		resolveUser: createRequestUserResolver(fx.db, fx.sessions, null),
	});
	const token = await fx.tokenFor("user");
	const call = fx.caller(totp.handleRequest);
	const setup: Call = (path, body) => call("POST", path, body, token);
	return { db: fx.db, totp, setup, path: "/auth/2fa/setup" };
}

async function plugin() {
	const theauth = await createTheAuth({
		database: { provider: "sqlite", url: ":memory:" },
		auth: { session: { secret: TEST_SESSION_SECRET } },
		plugins: [twoFactor()],
	});
	const now = new Date();
	await theauth.db
		.insert(users)
		.values({ id: "user", email: "user@example.com", createdAt: now, updatedAt: now });
	const created = await theauth.auth.session?.create("user");
	const setup: Call = (path, body) =>
		theauth.plugins.handleRequest(
			new Request(`http://localhost${path}`, {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					Authorization: `Bearer ${created?.token}`,
				},
				body: JSON.stringify(body),
			}),
		);
	const totp = createTotpModule({}, theauth.db);
	return { db: theauth.db, totp, setup, path: "/auth/2fa/enroll" };
}

describe.each([
	["headless setup", headless],
	["plugin enroll", plugin],
])("TOTP %s on an enabled account", (_name, build) => {
	async function enabled() {
		const fx = await build();
		const first = await fx.totp.setup("user");
		await fx.totp.enable("user", await totpCode(first.secret, 30));
		const record = async () =>
			(await fx.db.select().from(totpRecords).where(eq(totpRecords.userId, "user")))[0];
		return { ...fx, first, record };
	}

	it("is refused without a current code", async () => {
		const { setup, path, first, record } = await enabled();
		for (const body of [{}, { code: "" }, { code: "not-a-code" }]) {
			const res = await setup(path, body);
			expect(res?.status).toBe(403);
		}
		expect(await record()).toMatchObject({ secret: first.secret, enabled: true });
	});

	it("starts again with a valid current code", async () => {
		const { setup, path, first, record } = await enabled();
		const res = await setup(path, { code: await totpCode(first.secret) });
		expect(res?.status).toBe(200);
		expect((await record())?.secret).not.toBe(first.secret);
	});

	it("accepts an unused backup code", async () => {
		const { setup, path, first } = await enabled();
		const res = await setup(path, { code: first.backupCodes[0] });
		expect(res?.status).toBe(200);
	});

	it("still lets a pending enrolment restart without a code", async () => {
		const { setup, path, totp } = await build();
		await totp.setup("user");
		expect((await setup(path, {}))?.status).toBe(200);
	});
});

describe("TOTP setup called directly", () => {
	it("still replaces an enabled secret for server side callers", async () => {
		const fx = await sessionFixture(["user"]);
		const totp = createTotpModule({}, fx.db);
		const first = await totp.setup("user");
		await totp.enable("user", await totpCode(first.secret, 30));
		await totp.setup("user");
		expect(await totp.isEnabled("user")).toBe(false);
	});
});
