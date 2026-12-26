/**
 * SAML 2.0 and OIDC enterprise SSO. Connections link to organizations and route by email domain.
 * SAML: mandatory XML signature on the Response or Assertion (exclusive c14n, allowlisted algorithms), claims read only from the verified Assertion,
 * Issuer checked against `idpEntityId`, Conditions, audience, Recipient, Destination, InResponseTo bound to RelayState and an assertion replay cache.
 * OIDC: nonce and at_hash checks. Both: state expiry, rate limiting and audit logging.
 *
 * @example
 * ```typescript
 * const theauth = await createTheAuth({
 *   database: { provider: 'sqlite', url: 'theauth.db' },
 *   sso: {
 *     saml: [{ id: 'okta', name: 'Okta', entryPoint: '...', issuer: '...', idpEntityId: '...', cert: '...', callbackUrl: '...' }],
 *   },
 * });
 *
 * // Get SAML auth URL (redirect user to this)
 * const url = await theauth.sso.getSamlAuthUrl(connectionId);
 * ```
 */

import { and, eq } from "drizzle-orm";
import { generateId, sha256Raw, toHex } from "../crypto/web-crypto.js";
import type { Database } from "../db/database.js";
import { ssoConnections } from "../db/schema.js";
import type { TheAuthLogger } from "../observability/types.js";
import { memoryStorage } from "../storage/memory.js";
import type { TrustedProxyConfig } from "./client-ip.js";
import { createSamlStateStore } from "./saml-request-store.js";
import { createOidcFlow } from "./sso-oidc.js";
import { createOidcStateFlow } from "./sso-oidc-state.js";
import { limitFailures, RateLimiter } from "./sso-rate-limit.js";
import type { SsoManagementAccess } from "./sso-routes.js";
import { createSsoRouteHandlers } from "./sso-routes.js";
import { assertSamlProviderConfig, buildSamlAuthnRequest, parseSamlResponse } from "./sso-saml.js";
import { encodeState, validateStateToken } from "./sso-state.js";
import type {
	OidcProvider,
	SamlLoginResult,
	SamlProvider,
	SamlResponseOptions,
	SsoAuditEvent,
	SsoConfig,
	SsoConnection,
	SsoModule,
} from "./sso-types.js";
import {
	assertEmailDomain,
	emailInDomain,
	rowToConnection,
	SSO_ERROR,
	SsoError,
} from "./sso-types.js";

export function createSsoModule(
	config: SsoConfig,
	db: Database,
	deps?: {
		logger?: Pick<TheAuthLogger, "warn">;
		/** Who may manage connections over HTTP when no authorizer is set. */
		access?: SsoManagementAccess;
		/** Where the client IP comes from. Without it failed logins are only counted per connection. */
		trustedProxy?: TrustedProxyConfig;
		/** Decides the `Secure` flag of state cookies. */
		baseUrl?: string;
	},
): SsoModule {
	const samlProviders = new Map<string, SamlProvider>((config.saml ?? []).map((p) => [p.id, p]));
	const oidcProviders = new Map<string, OidcProvider>((config.oidc ?? []).map((p) => [p.id, p]));
	const stateTtlSeconds = config.stateTtlSeconds ?? 300;
	const rateLimiter = new RateLimiter(
		config.rateLimitMax ?? 10,
		config.rateLimitWindowSeconds ?? 60,
	);
	const startLimiter = new RateLimiter(
		config.startRateLimitMax ?? 100,
		config.rateLimitWindowSeconds ?? 60,
	);
	const auditLog = config.onAuditEvent ?? (() => {});
	const samlState = createSamlStateStore(
		config.storage ?? memoryStorage(),
		config.samlRequestTtlSeconds ?? 600,
	);

	const pruneInterval = setInterval(
		() => {
			rateLimiter.prune();
			startLimiter.prune();
		},
		5 * 60 * 1000,
	);
	// Allow the process to exit without waiting for this timer
	if (typeof pruneInterval === "object" && "unref" in pruneInterval) {
		pruneInterval.unref();
	}

	function emitAudit(event: Omit<SsoAuditEvent, "timestamp">): void {
		auditLog({ ...event, timestamp: new Date() });
	}

	async function createConnection(input: {
		orgId: string;
		providerId: string;
		type: "saml" | "oidc";
		domain: string;
	}): Promise<SsoConnection> {
		const id = `sso_${generateId().replace(/-/g, "")}`;
		const now = new Date();

		await db.insert(ssoConnections).values({
			id,
			orgId: input.orgId,
			providerId: input.providerId,
			type: input.type,
			domain: input.domain.toLowerCase(),
			enabled: 1,
			createdAt: now,
		});

		emitAudit({
			type: "sso_connection_created",
			connectionId: id,
			providerId: input.providerId,
			metadata: { orgId: input.orgId, domain: input.domain.toLowerCase() },
		});

		return {
			id,
			orgId: input.orgId,
			providerId: input.providerId,
			type: input.type,
			domain: input.domain.toLowerCase(),
			enabled: true,
			createdAt: now,
		};
	}

	async function getConnectionByDomain(domain: string): Promise<SsoConnection | null> {
		const rows = await db
			.select()
			.from(ssoConnections)
			.where(and(eq(ssoConnections.domain, domain.toLowerCase()), eq(ssoConnections.enabled, 1)));
		const row = rows[0];
		if (!row) return null;
		return rowToConnection(row);
	}

	async function listConnections(orgId: string): Promise<SsoConnection[]> {
		const rows = await db.select().from(ssoConnections).where(eq(ssoConnections.orgId, orgId));
		return rows.map(rowToConnection);
	}

	async function removeConnection(connectionId: string): Promise<void> {
		await db.delete(ssoConnections).where(eq(ssoConnections.id, connectionId));
		emitAudit({
			type: "sso_connection_removed",
			connectionId,
		});
	}

	async function getSamlAuthUrl(connectionId: string, relayState?: string): Promise<string> {
		const rows = await db.select().from(ssoConnections).where(eq(ssoConnections.id, connectionId));
		const conn = rows[0];
		if (!conn)
			throw new SsoError(
				SSO_ERROR.CONNECTION_NOT_FOUND,
				`SSO connection "${connectionId}" not found`,
			);
		if (conn.type !== "saml") {
			throw new SsoError(
				SSO_ERROR.CONNECTION_TYPE_MISMATCH,
				`Connection "${connectionId}" is not a SAML connection`,
			);
		}

		const provider = samlProviders.get(conn.providerId);
		if (!provider)
			throw new SsoError(
				SSO_ERROR.PROVIDER_NOT_CONFIGURED,
				`SAML provider "${conn.providerId}" not configured`,
			);

		assertSamlProviderConfig(provider);
		const { requestId, base64 } = await buildSamlAuthnRequest(provider);
		// RelayState carries an opaque single-use token bound to this AuthnRequest id; the app relay state stays server side.
		const token = await samlState.issue({ requestId, connectionId, appRelayState: relayState });
		const url = new URL(provider.entryPoint);
		url.searchParams.set("SAMLRequest", base64);
		url.searchParams.set("RelayState", token);

		return url.toString();
	}

	async function handleSamlResponse(
		connectionId: string,
		samlResponse: string,
		options?: string | SamlResponseOptions,
	): Promise<SamlLoginResult> {
		const opts: SamlResponseOptions =
			typeof options === "string" ? { expectedRequestId: options } : (options ?? {});
		emitAudit({ type: "sso_login_attempt", connectionId, metadata: { protocol: "saml" } });

		return limitFailures(
			rateLimiter,
			`saml:${connectionId}`,
			opts.clientKey,
			() => emitAudit({ type: "sso_login_failure", connectionId, error: "Rate limited" }),
			() => verifySamlLogin(connectionId, samlResponse, opts),
		);
	}

	async function verifySamlLogin(
		connectionId: string,
		samlResponse: string,
		opts: SamlResponseOptions,
	): Promise<SamlLoginResult> {
		const rows = await db.select().from(ssoConnections).where(eq(ssoConnections.id, connectionId));
		const conn = rows[0];
		if (!conn)
			throw new SsoError(
				SSO_ERROR.CONNECTION_NOT_FOUND,
				`SSO connection "${connectionId}" not found`,
			);

		const provider = samlProviders.get(conn.providerId);
		if (!provider)
			throw new SsoError(
				SSO_ERROR.PROVIDER_NOT_CONFIGURED,
				`SAML provider "${conn.providerId}" not configured`,
			);

		try {
			let expectedRequestId: string | null = opts.expectedRequestId ?? null;
			let appRelayState: string | undefined;
			if (expectedRequestId === null && opts.relayState) {
				const pending = await samlState.consume(opts.relayState, connectionId);
				if (!pending) {
					throw new SsoError(
						SSO_ERROR.SAML_REQUEST_NOT_FOUND,
						"No pending SAML request for this RelayState (unknown, expired or already used)",
					);
				}
				expectedRequestId = pending.requestId;
				appRelayState = pending.appRelayState;
			}
			if (expectedRequestId === null && provider.allowIdpInitiated !== true) {
				throw new SsoError(
					SSO_ERROR.SAML_REQUEST_NOT_FOUND,
					"Unsolicited SAML response: no pending AuthnRequest. Start the login with getSamlAuthUrl, or set allowIdpInitiated.",
				);
			}
			const parsed = await parseSamlResponse(samlResponse, provider, expectedRequestId);
			const fresh = await samlState.markAssertionUsed(
				conn.providerId,
				parsed.assertionId,
				parsed.replayTtlSeconds,
			);
			if (!fresh) {
				throw new SsoError(SSO_ERROR.SAML_REPLAY_DETECTED, "SAML assertion has already been used");
			}
			const { email, name } = parsed;
			assertEmailDomain(email, conn.domain, config.allowAnyEmailDomain);
			// SAML has no verification claim: the signed assertion vouches for its own domain only.
			const emailVerified = emailInDomain(email, conn.domain);

			const userIdHash = await sha256Raw(`${conn.providerId}:${email}`);
			const userId = `saml_${toHex(userIdHash).slice(0, 32)}`;

			emitAudit({
				type: "sso_login_success",
				connectionId,
				providerId: conn.providerId,
				email,
			});

			return {
				user: { id: userId, email, name, emailVerified },
				orgId: conn.orgId,
				sessionIndex: parsed.sessionIndex,
				relayState: appRelayState,
			};
		} catch (err) {
			emitAudit({
				type: "sso_login_failure",
				connectionId,
				providerId: conn.providerId,
				error: err instanceof Error ? err.message : "Unknown error",
			});
			throw err;
		}
	}

	async function generateState(): Promise<string> {
		return encodeState(stateTtlSeconds);
	}

	async function validateState(state: string): Promise<boolean> {
		return validateStateToken(state);
	}

	const { getOidcAuthUrl, handleOidcCallback, requireOidcProvider } = createOidcFlow({
		db,
		oidcProviders,
		rateLimiter,
		emitAudit,
		allowAnyEmailDomain: config.allowAnyEmailDomain,
	});
	const { handleRequest, handleLoginRequest } = createSsoRouteHandlers(
		{
			createConnection,
			listConnections,
			removeConnection,
			getSamlAuthUrl,
			handleSamlResponse,
			getOidcAuthUrl,
			handleOidcCallback,
		},
		{
			authorizeConnectionRoutes: config.authorizeConnectionRoutes,
			logger: deps?.logger,
			access: deps?.access,
			trustedProxy: deps?.trustedProxy,
			baseUrl: deps?.baseUrl,
			samlBinding:
				config.samlBrowserBinding === false
					? undefined
					: { ttlSeconds: config.samlRequestTtlSeconds ?? 600 },
			startLimiter,
			requireOidcProvider,
			connectionOrgId: async (id) =>
				(
					await db
						.select({ orgId: ssoConnections.orgId })
						.from(ssoConnections)
						.where(eq(ssoConnections.id, id))
				)[0]?.orgId,
			oidcState: createOidcStateFlow(db, config.stateTtlSeconds ?? 600),
		},
	);

	return {
		createConnection,
		getConnectionByDomain,
		listConnections,
		removeConnection,
		getSamlAuthUrl,
		handleSamlResponse,
		getOidcAuthUrl,
		handleOidcCallback,
		handleRequest,
		handleLoginRequest,
		generateState,
		validateState,
	};
}

export { spkiFromConfiguredKey } from "./saml-x509.js";
export { verifySamlSignature } from "./sso-saml.js";
export type { SamlLoginResult, SamlResponseOptions, XmlLimits, XmlNode } from "./sso-types.js";
export {
	checkXxe,
	findAllElements,
	findElement,
	getElementText,
	getSamlAttributeValue,
	parseXml,
	stripXmlComments,
} from "./sso-xml.js";
export type { OidcProvider, SamlProvider, SsoAuditEvent, SsoConfig, SsoConnection, SsoModule };
export { encodeState, SSO_ERROR, SsoError, validateStateToken };
