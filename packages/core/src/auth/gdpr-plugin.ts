/**
 * GDPR plugin for TheAuth.
 * Endpoints: GET    /auth/gdpr/export, download a JSON export of all personal data DELETE /auth/gdpr/delete, permanently delete the account POST   /auth/gdpr/anonymize, strip PII but keep the account shell
 *
 * @example
 * ```typescript
 * import { createTheAuth } from '@glinr/theauth';
 * import { gdpr } from '@glinr/theauth/auth';
 *
 * const theauth = await createTheAuth({
 *   database: { provider: 'sqlite', url: 'theauth.db' },
 *   plugins: [gdpr()],
 * });
 * ```
 */

import { json, parseBody } from "../plugin/helpers.js";
import type { TheAuthPlugin } from "../plugin/types.js";
import { createGdprModule } from "./gdpr.js";

export interface GdprPluginOptions {
	/** Keep audit rows, with ids replaced, when a user deletes the account. Default true. */
	keepAuditLogs?: boolean;
}

export function gdpr(options: GdprPluginOptions = {}): TheAuthPlugin {
	// Server side only: the person being audited must not choose whether the trail survives.
	const keepAuditLogs = options.keepAuditLogs ?? true;
	return {
		id: "theauth-gdpr",

		async init(ctx): Promise<undefined> {
			const module = createGdprModule(ctx.db, ctx.revocations);

			// GET /auth/gdpr/export
			// Returns a full JSON export of the authenticated user's data.
			ctx.addEndpoint({
				method: "GET",
				path: "/auth/gdpr/export",
				metadata: {
					requireAuth: true,
					description: "Export all personal data for the authenticated user (GDPR Art. 20)",
				},
				async handler(request, endpointCtx) {
					const user = await endpointCtx.getUser(request);
					if (!user) {
						return json({ error: "Authentication required" }, 401);
					}

					try {
						const data = await module.exportUserData(user.id);
						return json(data);
					} catch (err) {
						return json({ error: err instanceof Error ? err.message : "Export failed" }, 500);
					}
				},
			});

			// DELETE /auth/gdpr/delete
			// Permanently deletes the authenticated user's account and all associated data.
			// Requires a confirmation body: { confirm: "delete my account" }
			ctx.addEndpoint({
				method: "DELETE",
				path: "/auth/gdpr/delete",
				metadata: {
					requireAuth: true,
					description: "Delete account and all personal data (GDPR Art. 17)",
				},
				async handler(request, endpointCtx) {
					const user = await endpointCtx.getUser(request);
					if (!user) {
						return json({ error: "Authentication required" }, 401);
					}

					const bodyResult = await parseBody(request);
					if (!bodyResult.ok) return bodyResult.response;

					// Require explicit confirmation to prevent accidental deletion
					if (bodyResult.data.confirm !== "delete my account") {
						return json(
							{
								error:
									'Confirmation required. Send { "confirm": "delete my account" } in the request body.',
							},
							400,
						);
					}

					const deleteOrganizations =
						typeof bodyResult.data.deleteOrganizations === "boolean"
							? bodyResult.data.deleteOrganizations
							: false;

					try {
						const result = await module.deleteUser(user.id, {
							keepAuditLogs,
							deleteOrganizations,
						});
						return json({ success: true, ...result });
					} catch (err) {
						return json({ error: err instanceof Error ? err.message : "Deletion failed" }, 500);
					}
				},
			});

			// POST /auth/gdpr/anonymize
			// Replaces PII with anonymized values, keeping the account structure intact.
			ctx.addEndpoint({
				method: "POST",
				path: "/auth/gdpr/anonymize",
				metadata: {
					requireAuth: true,
					description: "Anonymize personal data while preserving account structure",
				},
				async handler(request, endpointCtx) {
					const user = await endpointCtx.getUser(request);
					if (!user) {
						return json({ error: "Authentication required" }, 401);
					}

					try {
						await module.anonymizeUser(user.id);
						return json({ success: true });
					} catch (err) {
						return json(
							{ error: err instanceof Error ? err.message : "Anonymization failed" },
							500,
						);
					}
				},
			});

			return undefined;
		},
	};
}
