import { createRateLimiter } from "@glinr/theauth/auth";
import { EmailAuthError, ErrorCodes, gateErrorResponse } from "./errors.js";
import { passwordChangeResponse } from "./password-change-sessions.js";
import type { EmailAuthModule } from "./types.js";

type EmailAuthOps = Pick<
	EmailAuthModule,
	"signUp" | "signIn" | "verifyEmail" | "requestReset" | "resetPassword" | "changePassword"
>;

/** Same budget as password sign-in. */
export const CHANGE_PASSWORD_LIMIT = { max: 10, window: 60 };

/** Routes `POST /auth/*` requests to the module. */
export function createRequestHandler(
	cookie: { cookieName?: string },
	ops: EmailAuthOps,
	sessionUser: (request: Request) => Promise<string | null>,
): EmailAuthModule["handleRequest"] {
	const { signUp, signIn, verifyEmail, requestReset, resetPassword, changePassword } = ops;

	// Keyed by user, not address: only a signed-in caller reaches the password check.
	const changeLimiter = createRateLimiter(CHANGE_PASSWORD_LIMIT);

	async function handleRequest(request: Request): Promise<Response | null> {
		const url = new URL(request.url);
		const path = url.pathname;
		const method = request.method.toUpperCase();

		if (method !== "POST") return null;

		function jsonOk(data: unknown, status = 200): Response {
			return new Response(JSON.stringify(data), {
				status,
				headers: { "Content-Type": "application/json" },
			});
		}

		function jsonError(code: string, message: string, status = 400): Response {
			return new Response(JSON.stringify({ error: { code, message } }), {
				status,
				headers: { "Content-Type": "application/json" },
			});
		}

		async function parseBody(): Promise<Record<string, unknown>> {
			try {
				return (await request.json()) as Record<string, unknown>;
			} catch {
				return {};
			}
		}

		try {
			if (path === "/auth/sign-up") {
				const body = await parseBody();
				const result = await signUp({
					email: String(body.email ?? ""),
					password: String(body.password ?? ""),
					name: body.name != null ? String(body.name) : undefined,
				});
				return jsonOk(result, 201);
			}

			if (path === "/auth/sign-in") {
				const body = await parseBody();
				const result = await signIn(
					{ email: String(body.email ?? ""), password: String(body.password ?? "") },
					{ request },
				);
				return jsonOk(result);
			}

			if (path === "/auth/verify-email") {
				const body = await parseBody();
				const result = await verifyEmail(String(body.token ?? ""));
				return jsonOk(result);
			}

			if (path === "/auth/forgot-password") {
				const body = await parseBody();
				await requestReset(String(body.email ?? ""));
				return jsonOk({ success: true });
			}

			if (path === "/auth/reset-password") {
				const body = await parseBody();
				const result = await resetPassword(
					String(body.token ?? ""),
					String(body.newPassword ?? ""),
				);
				return jsonOk(result);
			}

			if (path === "/auth/change-password") {
				// Acts on the session user only. A `userId` in the body is ignored.
				const userId = await sessionUser(request);
				if (!userId) {
					return jsonError("UNAUTHORIZED", "Authentication required.", 401);
				}
				const limit = changeLimiter.check(userId);
				if (!limit.allowed) {
					const wait = Math.ceil((limit.resetAt.getTime() - Date.now()) / 1000);
					const limited = jsonError("RATE_LIMITED", "Too many requests", 429);
					limited.headers.set("Retry-After", String(Math.max(wait, 1)));
					return limited;
				}
				const body = await parseBody();
				const result = await changePassword(
					userId,
					String(body.currentPassword ?? ""),
					String(body.newPassword ?? ""),
					{ request },
				);
				return passwordChangeResponse(result, request, cookie);
			}
		} catch (err) {
			if (err instanceof EmailAuthError) {
				const gated = gateErrorResponse(err);
				if (gated) return gated;
				const status =
					err.code === ErrorCodes.INVALID_CREDENTIALS ||
					err.code === ErrorCodes.USER_BANNED ||
					err.code === ErrorCodes.EMAIL_NOT_VERIFIED
						? 401
						: err.code === ErrorCodes.DUPLICATE_EMAIL
							? 409
							: err.code === ErrorCodes.USER_NOT_FOUND
								? 404
								: 400;
				return jsonError(err.code, err.message, status);
			}
			return jsonError("INTERNAL_ERROR", "An unexpected error occurred.", 500);
		}

		return null;
	}

	return handleRequest;
}
