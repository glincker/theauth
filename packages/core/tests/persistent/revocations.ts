/** How the harness drives each revocation path. */

import { expect } from "vitest";
import { totpCode } from "./authenticator.js";
import type { Harness, Saved } from "./state.js";
import { devices, ensureTotp, familyOf, need, sessions, userOf } from "./state.js";
import { call, REMEMBER_COOKIE, SCIM_TOKEN, SESSION_COOKIE } from "./world.js";

export type Revocation = (h: Harness, target: Saved, keep: Saved | undefined) => Promise<void>;

const sessionCookie = (saved: Saved | undefined) => ({
	[SESSION_COOKIE]: need(saved, "keep device").session,
});

const currentSessionOf = async (h: Harness, target: Saved) =>
	need(await familyOf(h, target.remember), "family").sessionId;

export const REVOKE: Record<string, Revocation> = {
	async logout(h, target) {
		const reply = await call(h.world, "POST", "/auth/sign-out", {
			cookies: { [SESSION_COOKIE]: target.session, [REMEMBER_COOKIE]: target.remember },
		});
		expect(reply.status).toBe(200);
		expect(reply.cleared).toContain(REMEMBER_COOKIE);
	},
	async revoke_one(h, target) {
		await sessions(h).revoke(await currentSessionOf(h, target));
	},
	async revoke_others(h, target, kept) {
		const current = need(await sessions(h).validate(need(kept, "keep").session), "kept session");
		await devices(h).revokeOthers(userOf(h, target.user).id, current.id);
	},
	async revoke_all(h, target) {
		await sessions(h).revokeAll(userOf(h, target.user).id);
	},
	async password_change(h, target, kept) {
		const user = userOf(h, target.user);
		const next = `${user.password}-2`;
		const reply = await call(h.world, "POST", "/auth/email/change-password", {
			body: { current: user.password, newPassword: next },
			cookies: sessionCookie(kept),
		});
		expect(reply.status).toBe(200);
		user.password = next;
	},
	async password_reset(h, target) {
		const user = userOf(h, target.user);
		await call(h.world, "POST", "/auth/email/forgot-password", { body: { email: user.email } });
		const token = need(h.world.mail.get(`reset:${user.email}`), "reset token");
		user.password = `${user.password}-r`;
		const reply = await call(h.world, "POST", "/auth/email/reset-password", {
			body: { token, password: user.password },
		});
		expect(reply.status).toBe(200);
	},
	async mfa_reset(h, target, kept) {
		const secret = await ensureTotp(h, target.user);
		const reply = await call(h.world, "POST", "/auth/2fa/disable", {
			body: { code: totpCode(secret) },
			cookies: sessionCookie(kept),
		});
		expect(reply.status).toBe(200);
	},
	async disable(h, target) {
		await need(h.world.instance().auth.admin, "admin").banUser(userOf(h, target.user).id);
	},
	async enable(h, target) {
		await need(h.world.instance().auth.admin, "admin").unbanUser(userOf(h, target.user).id);
	},
	async delete(h, target) {
		await need(h.world.instance().auth.admin, "admin").deleteUser(userOf(h, target.user).id);
	},
	async scim_deprovision(h, target) {
		const reply = await call(h.world, "DELETE", `/scim/v2/Users/${userOf(h, target.user).id}`, {
			headers: { authorization: `Bearer ${SCIM_TOKEN}` },
		});
		expect(reply.status).toBe(204);
	},
	async admin_revoke(h, target) {
		// What an admin tool does: revoke the user's session by id.
		await sessions(h).revoke(await currentSessionOf(h, target));
	},
};
