/** Remember capture for the sign-in routes that modules serve through their own `handleRequest`. */

import { captureResponse } from "./capture.js";
import { isJsonRequest } from "./intent.js";
import type { PersistWeb } from "./web.js";

type ModuleHandler = (request: Request) => Promise<Response | null>;

const SIGN_IN_ROUTES = new Set([
	"/auth/username/sign-in",
	"/auth/username/sign-up",
	"/auth/magic-link/send",
	"/auth/magic-link/verify",
	"/auth/otp/send",
	"/auth/otp/verify",
	"/auth/phone/send-code",
	"/auth/phone/verify",
]);

export function captureModuleRoutes(
	web: PersistWeb,
	handle: ModuleHandler,
	canonicalPath: (pathname: string) => string = (pathname) => pathname,
): ModuleHandler {
	return (request) => {
		const path = canonicalPath(new URL(request.url).pathname);
		// A POST another site can send without a preflight never touches remember cookies.
		const forgeable = request.method !== "GET" && !isJsonRequest(request);
		if (!SIGN_IN_ROUTES.has(path) || forgeable) return handle(request);
		return captureResponse(web, { path }, request, () => handle(request));
	};
}
