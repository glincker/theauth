/** Builds persistent sessions for one instance and attaches it to the session manager and routes. */

import type { EmailOtpModule } from "../../auth/email-otp.js";
import type { EmailPasswordModule } from "../../auth/email-password.js";
import type { MagicLinkModule } from "../../auth/magic-link.js";
import type { PhoneAuthModule } from "../../auth/phone.js";
import type { TotpModule } from "../../auth/totp.js";
import type { UsernameAuthModule } from "../../auth/username.js";
import type { Database } from "../../db/database.js";
import { resolveEnabledFeatures } from "../../db/migrate/features.js";
import type { DatabaseHookRunner } from "../../hooks/database-hooks.js";
import type { TheAuthLogger } from "../../observability/types.js";
import type { PluginRegistry } from "../../plugin/runner.js";
import type { EndpointContext } from "../../plugin/types.js";
import type { SecondaryStorage } from "../../storage/types.js";
import type { TheAuthConfig } from "../../types.js";
import { resolveSessionActivity } from "../activity.js";
import type { SessionManager, SessionObserver } from "../session.js";
import { DEFAULT_MAX_AGE_SECONDS } from "../session.js";
import { createPersistentApi } from "./api.js";
import { captureRemember } from "./capture.js";
import { registerDeviceCascade, registerRehashCarrier } from "./cascade.js";
import { resolvePersistentConfig } from "./config.js";
import type { PersistContext } from "./context.js";
import { revokeUserFamilies } from "./manage.js";
import { cascadeRevocations, createSessionObserver } from "./manager.js";
import { captureModuleRoutes } from "./module-routes.js";
import { persistentEndpoints } from "./routes.js";
import { carryStamps } from "./stamp.js";
import { createFamilyStore } from "./store.js";
import type { PersistentSessions } from "./types.js";
import type { PersistWeb } from "./web.js";
import { rememberTokenOf } from "./web.js";
import { wrapExisting } from "./wrappers.js";

export interface PersistenceDeps {
	db: Database;
	databaseHooks: DatabaseHookRunner;
	logger: TheAuthLogger;
}

export interface AttachedModules {
	emailPasswordModule: EmailPasswordModule | null;
	usernameModule: UsernameAuthModule | null;
	totpModule: TotpModule | null;
	magicLinkModule: MagicLinkModule | null;
	emailOtpModule: EmailOtpModule | null;
	phoneModule: PhoneAuthModule | null;
}

export interface Persistence {
	observer: SessionObserver;
	/** Takes the plain manager and returns the one the rest of the instance must use. */
	attach(base: SessionManager): SessionManager;
	api(): PersistentSessions;
	/** Ends devices on a credential change and remembers sign-ins on the modules' own routes. */
	attachModules(modules: AttachedModules): void;
	mount(
		registry: Pick<PluginRegistry, "endpoints">,
		endpointContext: EndpointContext,
		rateLimitStore: SecondaryStorage | undefined,
	): void;
}

/** Null unless `auth.session.persistent` is set, so everything else stays as it is. */
export function createPersistence(
	config: TheAuthConfig,
	deps: PersistenceDeps,
): Persistence | null {
	const session = config.auth?.session;
	if (!session?.persistent) return null;
	const sessionSeconds = session.maxAge ?? DEFAULT_MAX_AGE_SECONDS;
	const resolved = resolvePersistentConfig(
		session.persistent,
		session.cookieName ?? "theauth_session",
		sessionSeconds,
	);
	const activity = resolveSessionActivity(session);
	let base: SessionManager | null = null;
	const observer = createSessionObserver(() => ctx);
	const ctx: PersistContext = {
		admit: (userId, replacing) => observer.admit(userId, replacing),
		config: resolved,
		db: deps.db,
		store: createFamilyStore(deps.db),
		features: resolveEnabledFeatures(config),
		databaseHooks: deps.databaseHooks,
		logger: deps.logger,
		sessionSecret: session.secret,
		sessionSeconds,
		sessionIdleMs: activity.idleTimeoutMs,
		clock: () => Math.floor(activity.now() / 1000),
		sessions() {
			if (!base) throw new Error("theauth: persistent sessions have no session manager");
			return base;
		},
	};
	const web: PersistWeb = {
		ctx,
		sessionCookieName: session.cookieName ?? "theauth_session",
		baseUrl: config.baseUrl,
		trustedProxy: config.trustedProxy,
	};
	const endDevices = (userId: string, reason: string, keepSessions?: boolean, except?: string) =>
		revokeUserFamilies(ctx, userId, reason, {
			keepSessions: keepSessions === true,
			...(except && { exceptSessionId: except }),
		});

	return {
		observer,
		attach(manager) {
			base = manager;
			registerDeviceCascade(
				deps.db,
				async (userId, reason, options) => {
					await endDevices(userId, reason, options?.keepSessions, options?.exceptSessionId);
					if (options?.erase === true) await ctx.store.eraseUser(userId);
				},
				deps.logger,
			);
			registerRehashCarrier(deps.db, (userId, passwordHash, write) =>
				carryStamps(ctx, userId, passwordHash, write),
			);
			return cascadeRevocations(ctx, manager);
		},
		api: () => createPersistentApi(web),
		attachModules(modules) {
			const { emailPasswordModule, usernameModule, totpModule, magicLinkModule } = modules;
			const callbackPath = config.magicLink?.callbackPath;
			for (const module of [usernameModule, modules.emailOtpModule, modules.phoneModule]) {
				if (module) module.handleRequest = captureModuleRoutes(web, module.handleRequest);
			}
			if (magicLinkModule) {
				magicLinkModule.handleRequest = captureModuleRoutes(
					web,
					magicLinkModule.handleRequest,
					(path) => (path === callbackPath ? "/auth/magic-link/verify" : path),
				);
			}
			// Wrapped in place, so the password and TOTP modules stay unaware of devices.
			for (const module of [emailPasswordModule, usernameModule]) {
				if (!module) continue;
				const change = module.changePassword;
				module.changePassword = async (userId, current, next, context) => {
					const result = await change(userId, current, next, context);
					await endDevices(userId, "password_changed", true);
					return result;
				};
			}
			if (!totpModule) return;
			const disable = totpModule.disable;
			totpModule.disable = async (userId, code) => {
				const result = await disable(userId, code);
				if (result.disabled) await endDevices(userId, "mfa_reset", true);
				return result;
			};
		},
		mount(registry, endpointContext, rateLimitStore) {
			registry.endpoints.forEach((endpoint, index) => {
				if (!endpoint.path.startsWith("/auth/")) return;
				registry.endpoints[index] = wrapExisting(web, endpoint) ?? captureRemember(web, endpoint);
			});
			registry.endpoints.push(...persistentEndpoints(web, rateLimitStore));
			endpointContext.authFailureCode = (request) =>
				rememberTokenOf(web, request) ? "session_expired" : undefined;
		},
	};
}
