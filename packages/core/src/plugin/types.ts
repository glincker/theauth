import type { TrustedProxyConfig } from "../auth/client-ip.js";
import type { SignInGate } from "../auth/sign-in-gate.js";
import type { ResolvedUser } from "../auth/types.js";
import type { Database } from "../db/database.js";
import type { RevocationBus } from "../mcp/revocation-bus.js";
import type { Session, SessionManager } from "../session/session.js";
import type { SecondaryStorageResolver } from "../storage/types.js";
import type { AuthConfig } from "../types.js";

/** Context passed to plugin init */
export interface PluginContext {
	db: Database;
	config: AuthConfig;
	/** Register an API endpoint that adapters will mount */
	addEndpoint: (endpoint: PluginEndpoint) => void;
	/** Register a DB migration (CREATE TABLE statement) */
	addMigration: (sql: string) => void;
	/** Shared session manager, null if auth.session not configured */
	sessionManager: SessionManager | null;
	/** Per-feature secondary storage resolved from `createTheAuth({ secondaryStorage })`. Optional so hand-built contexts in tests keep compiling; always set by createTheAuth. */
	secondaryStorage?: SecondaryStorageResolver;
	/**
	 * Central sign-in gate (forced password change, 2FA policy, trusted devices). Session-issuing plugins call `signInGate.evaluate(...)` before creating a session. Optional so hand-built contexts keep compiling.
	 */
	signInGate?: SignInGate;
	/** The instance revocation bus. Plugins that end a user's access (ban, delete, deprovision) push `sub` and `agent` rows through it so MCP tokens die everywhere. Optional so hand-built contexts keep compiling; always set by createTheAuth. */
	revocations?: RevocationBus;
}

/** An API endpoint registered by a plugin */
export interface PluginEndpoint {
	/** HTTP method */
	method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
	/** Path relative to basePath, e.g., "/auth/sign-in" */
	path: string;
	/** Handler receives Web API Request, returns Response */
	handler: (request: Request, context: EndpointContext) => Promise<Response>;
	/** Optional metadata */
	metadata?: {
		/** Rate limit for this endpoint. `window` is in seconds (not milliseconds), `max` is the number of requests allowed per window per client IP. */
		rateLimit?: { window: number; max: number };
		/** Whether this endpoint requires authentication */
		requireAuth?: boolean;
		/** Description for OpenAPI */
		description?: string;
	};
}

/** Context available inside endpoint handlers */
export interface EndpointContext {
	db: Database;
	/** Get the authenticated user from the request (if session exists) */
	getUser: (request: Request) => Promise<ResolvedUser | null>;
	/** Get a session by token */
	getSession: (token: string) => Promise<Session | null>;
	/** Trusted proxy config from `createTheAuth({ trustedProxy })`, used to resolve client IPs. */
	trustedProxy?: TrustedProxyConfig;
	/** Extra origins the HTTP handler was told to trust, for routes with their own origin check. */
	trustedOrigins?: string[];
	/** Machine readable `code` for the router's 401, when there is one to add. */
	authFailureCode?: (request: Request) => string | undefined;
}

/** Plugin definition */
export interface TheAuthPlugin {
	/** Unique plugin identifier */
	id: string;

	/** Plugin initialization - runs during createTheAuth() */
	init?: (ctx: PluginContext) => Promise<PluginInitResult | undefined>;

	/** Database schema (Drizzle table definitions for type safety) */
	schema?: Record<string, unknown>;

	/** Lifecycle hooks */
	hooks?: {
		/** Before any auth operation */
		onRequest?: (request: Request) => Promise<Request | Response | undefined>;
		/** After successful authentication */
		onAuthenticate?: (user: ResolvedUser, session: Session) => Promise<void>;
		/** Before session creation */
		onSessionCreate?: (userId: string) => Promise<Record<string, unknown> | undefined>;
		/** On session revocation */
		onSessionRevoke?: (sessionId: string) => Promise<void>;
	};
}

export interface PluginInitResult {
	/** Additional properties to merge into the auth instance */
	context?: Record<string, unknown>;
}

/** @deprecated Use `TheAuthPlugin` instead. Will be removed in a future major version. */
export type AuthPlugin = TheAuthPlugin;
