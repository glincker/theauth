import { EmailAuthError, ErrorCodes, gateErrorResponse } from "./errors.js";
import { passwordChangeResponse } from "./password-change-sessions.js";
import type { EmailAuthModule } from "./types.js";

type EmailAuthOps = Pick<
	EmailAuthModule,
	"signUp" | "signIn" | "verifyEmail" | "requestReset" | "resetPassword" | "changePassword"
>;

/** Routes `POST /auth/*` requests to the module. */
export function createRequestHandler(
	cookie: { cookieName?: string },
	ops: EmailAuthOps,
): EmailAuthModule["handleRequest"] {
	const { signUp, signIn, verifyEmail, requestReset, resetPassword, changePassword } = ops;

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
				const body = await parseBody();
				// Expects userId in header or body for now. Caller handles auth
				const userId = String(body.userId ?? "");
				if (!userId) {
					return jsonError("UNAUTHORIZED", "Missing userId.", 401);
				}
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
					err.code === ErrorCodes.INVALID_CREDENTIALS || err.code === ErrorCodes.EMAIL_NOT_VERIFIED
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
