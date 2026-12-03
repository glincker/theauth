/**
 * "Keep me signed in" end to end, against the real HTTP handler and an in-memory database:
 * sign in with `remember`, lose the session, refresh, list devices and sign the device out.
 */

import { randomBytes } from "node:crypto";
import { createTheAuth } from "@glinr/theauth";
import { createTheAuthHandler } from "@glinr/theauth/http";
import type { Reply } from "./browser.js";
import { createBrowser } from "./browser.js";

const ORIGIN = "http://localhost:3000";
const SESSION = "theauth_session";
const REMEMBER = "theauth_remember";

// Load these from your secret store. Every instance needs the same values.
const secretFrom = (name: string): string =>
	process.env[name] ?? randomBytes(48).toString("base64");

const auth = await createTheAuth({
	database: { provider: "sqlite", url: ":memory:" },
	baseUrl: ORIGIN,
	emailPassword: { requireVerification: false },
	auth: {
		session: {
			secret: secretFrom("THEAUTH_SESSION_SECRET"),
			maxAge: 60 * 60, // one hour
			persistent: { secret: secretFrom("THEAUTH_REMEMBER_SECRET") },
		},
	},
});

const handle = createTheAuthHandler(auth, {
	routes: { management: false, explain: false, devices: false, mcp: false },
});
const browser = createBrowser(ORIGIN, handle);
const say = (line: string) => process.stdout.write(`${line}\n`);

function expect(step: string, reply: Reply, status: number): void {
	if (reply.status !== status) {
		throw new Error(
			`${step}: expected ${status}, got ${reply.status} ${JSON.stringify(reply.body)}`,
		);
	}
	say(`ok  ${step} (${status})`);
}

function check(step: string, condition: boolean): void {
	if (!condition) throw new Error(`${step}: failed`);
	say(`ok  ${step}`);
}

const credentials = { email: "ada@example.com", password: "correct horse battery staple" };
expect(
	"sign up",
	await browser.send("POST", "/auth/email/sign-up", { ...credentials, name: "Ada" }),
	201,
);

browser.cookies.clear();
const signIn = await browser.send("POST", "/auth/email/sign-in", {
	...credentials,
	remember: true,
});
expect("sign in with remember", signIn, 200);
check("both cookies are set", SESSION in signIn.set && REMEMBER in signIn.set);
const firstToken = signIn.set[REMEMBER] ?? "";

// The session ends: here the browser simply loses its session cookie.
browser.cookies.delete(SESSION);
const expired = await browser.send("GET", "/auth/session");
expect("session is gone", expired, 401);
check("the 401 says session_expired", JSON.stringify(expired.body).includes("session_expired"));

const refreshed = await browser.send("POST", "/auth/session/refresh");
expect("refresh", refreshed, 200);
check("the remember token rotated", refreshed.set[REMEMBER] !== firstToken);
expect("signed in again", await browser.send("GET", "/auth/session"), 200);

// A second tab still holding the previous token gets the very same successor.
const tab = createBrowser(ORIGIN, handle);
tab.cookies.set(REMEMBER, firstToken);
const replay = await tab.send("POST", "/auth/session/refresh");
expect("second tab refreshes inside the grace window", replay, 200);
check("both tabs hold identical cookies", replay.set[REMEMBER] === refreshed.set[REMEMBER]);

const list = await browser.send("GET", "/auth/session-families");
expect("list devices", list, 200);
const devices = (list.body as { devices: Array<{ id: string; current: boolean }> }).devices;
const current = devices.find((d) => d.current);
check("one device, marked current", devices.length === 1 && current !== undefined);

const remember = browser.cookies.get(REMEMBER) ?? "";
expect(
	"sign the device out",
	await browser.send("DELETE", `/auth/session-families/${current?.id}`),
	204,
);
browser.cookies.set(REMEMBER, remember);
expect("its remember token is dead", await browser.send("POST", "/auth/session/refresh"), 401);

say("done");
