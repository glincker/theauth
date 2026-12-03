/** Turns a freshly issued full session into a remembered device, applying the exclusions. */

import type { Result } from "../../mcp/types.js";
import type { Session } from "../session.js";
import { createFamily } from "./manage.js";
import type { RememberGrant, RememberMethod, RememberOptions } from "./types.js";
import type { PersistWeb } from "./web.js";
import { clientDetails, rememberCookie } from "./web.js";

/** Sessions that are not an interactive sign-in of the user themselves. */
function nonInteractive(session: Session): boolean {
	const meta = session.metadata ?? {};
	return (
		meta.anonymous === true ||
		meta.impersonating === true ||
		meta.sessionType === "impersonation" ||
		meta.sessionType === "anonymous" ||
		meta.sessionType === "device" ||
		meta.source === "device"
	);
}

export function methodFromAuth(session: Session): RememberMethod {
	const used = new Set(session.auth?.events.map((e) => e.method) ?? []);
	if (used.has("totp")) return "mfa";
	if (used.has("passkey") || used.has("passkey_presence")) return "passkey";
	if (used.has("password")) return "password";
	if (used.has("federated")) return "oauth";
	return "programmatic";
}

const refusal = (code: string, message: string) => ({
	success: false as const,
	error: { code, message },
});

export async function grantRemember(
	web: PersistWeb,
	sessionToken: string,
	options: RememberOptions = {},
): Promise<Result<RememberGrant>> {
	const { ctx } = web;
	try {
		const session = await ctx.sessions().validate(sessionToken);
		if (!session) return refusal("invalid_session", "Session is not valid");
		const method = options.method ?? methodFromAuth(session);
		const { allowSaml, eligible } = ctx.config.options;
		const saml = method === "saml" || session.metadata?.saml === true;
		if (nonInteractive(session) || (saml && allowSaml !== true)) {
			return refusal("not_eligible", "This session cannot be remembered");
		}
		if (eligible && !(await eligible({ userId: session.userId, session, method }))) {
			return refusal("not_eligible", "This session cannot be remembered");
		}
		const details = options.request ? clientDetails(web, options.request) : undefined;
		const family = await createFamily(ctx, session, {
			method,
			userAgent: options.userAgent ?? details?.userAgent ?? "",
			ip: options.ip ?? details?.ip ?? "",
		});
		return {
			success: true,
			data: {
				...family,
				setCookie: rememberCookie(
					web,
					options.request,
					family.rememberToken,
					family.rememberExpiresAt,
				),
			},
		};
	} catch (error) {
		ctx.logger.warn("theauth: remember this sign-in failed", {
			error: error instanceof Error ? error.message : String(error),
		});
		return refusal("remember_unavailable", "This sign-in could not be remembered");
	}
}
