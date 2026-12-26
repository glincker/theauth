import { isImpersonationRequest } from "../auth/request-user.js";
import { errorResponse } from "./respond.js";
import type { RouteContext } from "./types.js";

/** Wraps a route that hands out a credential or grant, which would outlive an impersonation session. */
export function noImpersonation(
	handle: (ctx: RouteContext) => Promise<Response>,
): (ctx: RouteContext) => Promise<Response> {
	return async (ctx) =>
		(await isImpersonationRequest(ctx.request, ctx.auth.auth.session))
			? errorResponse("FORBIDDEN", "Not allowed while impersonating", 403)
			: handle(ctx);
}
