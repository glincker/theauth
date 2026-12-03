/** How the harness signs in through each method. */

import { expect } from "vitest";
import { passkeyCredentials } from "../../src/db/schema.js";
import { makeAuthenticator, totpCode } from "./authenticator.js";
import type { Harness, Saved } from "./state.js";
import { devices, ensureTotp, keep, need, userOf } from "./state.js";
import type { Reply } from "./world.js";
import { call, INTENT_COOKIE, passwordSignIn } from "./world.js";

const intentOf = (reply: Reply) => ({ [INTENT_COOKIE]: reply.cookies[INTENT_COOKIE] });

/** Built-in flows that answer with the session token in JSON are remembered through `remember()`. */
async function rememberJson(
	h: Harness,
	name: string,
	reply: Reply,
	remember: boolean,
	method: "magic_link" | "email_code",
): Promise<Saved> {
	expect(reply.status).toBe(200);
	const token = (reply.body.session as { token: string }).token;
	const saved = keep(h, name, reply);
	saved.session = token;
	h.issued.push(token);
	if (!remember) return saved;
	const grant = await devices(h).remember(token, { method });
	if (!grant.success) throw new Error(grant.error.message);
	saved.remember = grant.data.rememberToken;
	h.issued.push(saved.remember);
	return saved;
}

export const SIGN_IN: Record<
	string,
	(h: Harness, name: string, remember: boolean) => Promise<Saved>
> = {
	async password(h, name, remember) {
		const reply = await passwordSignIn(h.world, userOf(h, name), { remember });
		expect(reply.status).toBe(200);
		return keep(h, name, reply);
	},
	async signup(h, name, remember) {
		const email = `${name}+${h.issued.length}@ps.example.com`;
		const reply = await call(h.world, "POST", "/auth/email/sign-up", {
			body: { email, password: userOf(h, name).password, remember },
		});
		expect(reply.status).toBe(201);
		return keep(h, name, reply);
	},
	async mfa(h, name, remember) {
		const secret = await ensureTotp(h, name);
		const first = await passwordSignIn(h.world, userOf(h, name), { remember });
		expect(first.body.twoFactorRequired).toBe(true);
		const reply = await call(h.world, "POST", "/auth/sign-in/two-factor", {
			body: { challenge: first.body.challenge, code: totpCode(secret) },
			cookies: intentOf(first),
		});
		expect(reply.status).toBe(200);
		return keep(h, name, reply);
	},
	async passkey(h, name, remember) {
		const user = userOf(h, name);
		const key = await makeAuthenticator(`cred-${name}-${h.issued.length}`);
		const now = new Date();
		await h.world.db.insert(passkeyCredentials).values({
			id: key.credentialId,
			userId: user.id,
			credentialId: key.credentialId,
			publicKey: key.publicKey,
			counter: 0,
			createdAt: now,
			lastUsedAt: now,
		});
		const options = await call(h.world, "POST", "/auth/passkey/authenticate/options", {
			body: { userId: user.id, remember },
		});
		const reply = await call(h.world, "POST", "/auth/passkey/authenticate/verify", {
			body: { response: await key.assert(options.body.challenge as string) },
			cookies: intentOf(options),
		});
		expect(reply.status).toBe(200);
		return keep(h, name, reply);
	},
	async oauth(h, name, remember) {
		h.world.oauthEmail.current = userOf(h, name).email;
		const start = await call(
			h.world,
			"GET",
			`/auth/oauth/authorize/mock?remember=${remember ? 1 : 0}`,
		);
		expect(start.status).toBe(302);
		const state = new URL(start.headers.get("location") ?? "").searchParams.get("state");
		const reply = await call(h.world, "GET", `/auth/oauth/callback/mock?code=c&state=${state}`, {
			cookies: intentOf(start),
		});
		expect(reply.status).toBe(302);
		return keep(h, name, reply);
	},
	async magic_link(h, name, remember) {
		const { email } = userOf(h, name);
		const sent = await call(h.world, "POST", "/auth/magic-link/send", {
			body: { email, remember },
		});
		expect(sent.status).toBe(200);
		const token = need(h.world.mail.get(`magic:${email}`), "magic link");
		const reply = await call(
			h.world,
			"GET",
			`/auth/magic-link/verify?token=${encodeURIComponent(token)}`,
			{
				cookies: intentOf(sent),
			},
		);
		return rememberJson(h, name, reply, remember, "magic_link");
	},
	async email_code(h, name, remember) {
		const { email } = userOf(h, name);
		const sent = await call(h.world, "POST", "/auth/email-otp/send", { body: { email, remember } });
		expect(sent.status).toBe(200);
		const code = need(h.world.mail.get(`otp:${email}`), "email code");
		const reply = await call(h.world, "POST", "/auth/email-otp/verify", {
			body: { email, code },
			cookies: intentOf(sent),
		});
		return rememberJson(h, name, reply, remember, "email_code");
	},
};
