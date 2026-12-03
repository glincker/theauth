/** Public types of persistent sessions ("keep me signed in" with rotating remember tokens). */

import type { Result } from "../../mcp/types.js";
import type { Session } from "../session.js";

/** Sign-in method recorded on a device. */
export type RememberMethod =
	| "password"
	| "signup"
	| "mfa"
	| "passkey"
	| "magic_link"
	| "email_code"
	| "oauth"
	| "saml"
	| "phone"
	| "programmatic";

export type RefreshErrorCode =
	| "remember_invalid"
	| "remember_expired"
	| "remember_reused"
	| "refresh_denied"
	| "refresh_unavailable";

export type RefreshDecision = "allow" | "deny" | "revoke";

/** One remembered device sign-in as applications and users see it. */
export interface SessionFamilyView {
	id: string;
	/** Session of the current generation. It may have expired. */
	sessionId: string;
	/** True while that session can still authenticate requests. */
	live: boolean;
	/** False once remember was turned off for the device. */
	persistent: boolean;
	/** True for the caller's own device. */
	current: boolean;
	method: RememberMethod;
	label: string;
	deviceLabel: string;
	userAgent: string;
	ipPrefix: string;
	/** The original sign-in. Refreshes never move it. */
	signedInAt: Date;
	lastUsedAt: Date;
	idleDeadline: Date;
	absoluteDeadline: Date;
}

export interface RememberEligibility {
	userId: string;
	session: Session;
	method: RememberMethod;
}

export interface RememberLimitsInput {
	userId: string;
	method: RememberMethod;
}

/** Per user limits. Only values shorter than the configured ones apply. */
export interface RememberLimits {
	idleTimeoutMs?: number;
	absoluteLifetimeMs?: number;
}

export interface RefreshCheckInput {
	user: { id: string; email: string; name: string | null };
	family: SessionFamilyView;
}

/** Turns on persistent sessions. Unset (the default) leaves every behavior unchanged. */
export interface PersistentSessionsConfig {
	/** Derives rotated tokens, so parallel refreshes get identical cookies. At least 32 bytes, shared by every instance. */
	secret: string;
	/** Still accepted for tokens rotated before a secret change. */
	previousSecrets?: string[];
	/** Ends a device unused for this long. Default 30 days. Must be longer than the session `maxAge`. */
	idleTimeoutMs?: number;
	/** Ends a device this long after its original sign-in. Default 90 days. */
	absoluteLifetimeMs?: number;
	/** How long the previous token still returns the same successor. Default 30 seconds, at most 5 minutes. */
	graceMs?: number;
	/** Remember cookie name. Default `theauth_remember`. */
	cookieName?: string;
	/** Lets SAML sign-ins be remembered. Off by default: the identity provider owns that lifetime. */
	allowSaml?: boolean;
	/** Can refuse remember for a session, for example demo or kiosk accounts. A throw refuses. */
	eligible?: (input: RememberEligibility) => boolean | Promise<boolean>;
	/** Shortens lifetimes per user. Runs at sign-in and on every refresh. */
	limits?: (input: RememberLimitsInput) => RememberLimits | Promise<RememberLimits>;
	/** Runs on every refresh after the built-in user checks. A throw refuses without revoking. */
	check?: (input: RefreshCheckInput) => RefreshDecision | Promise<RefreshDecision>;
	/** Called after a reused token revoked its device. */
	onReuse?: (family: SessionFamilyView) => void | Promise<void>;
	/** Per client budget of the refresh route per minute. Default 60. */
	refreshRateLimitPerMinute?: number;
}

export interface PersistentRefreshInput {
	rememberToken: string;
	/** The session cookie, if any. A live session of the same device makes the refresh a no-op. */
	sessionToken?: string;
	userAgent?: string;
	ip?: string;
}

/** A cookie a refresh sets or deletes, for frameworks with their own cookie API. */
export interface PageCookie {
	name: string;
	/** Decoded. Empty for a deletion. */
	value: string;
	path: string;
	domain?: string;
	expires?: Date;
	maxAge?: number;
	httpOnly: boolean;
	secure: boolean;
	sameSite: "strict" | "lax" | "none";
}

/** A successful refresh. With `rotated: false` the caller keeps its cookies and both tokens are null. */
export interface PersistentRefreshOutcome {
	rotated: boolean;
	session: Session;
	sessionToken: string | null;
	rememberToken: string | null;
	rememberExpiresAt: Date;
	family: SessionFamilyView;
}

/** Result of a server side refresh. Append every `setCookies` entry to the response, on failure too. */
export type RequestRefresh = Result<{ session: Session; rotated: boolean }> & {
	setCookies: string[];
	/** The same cookies as `setCookies`, parsed. */
	cookies: PageCookie[];
	/** The request's `Cookie` header with those changes applied, for code later in the same request. */
	cookieHeader: string;
};

export interface RememberOptions {
	/** Recorded on the device. Derived from the session's authentication methods when unset. */
	method?: RememberMethod;
	/** Supplies the user agent, client IP and the cookie `Secure` decision. */
	request?: Request;
	userAgent?: string;
	ip?: string;
}

export interface RememberGrant {
	rememberToken: string;
	rememberExpiresAt: Date;
	/** Ready made `Set-Cookie` value for browser clients. */
	setCookie: string;
}

/** `theauth.persistentSessions`. Every id taken from a user is checked against `userId`. */
export interface PersistentSessions {
	/** Trades a remember token for a session. Prefer `POST /auth/session/refresh`, which sets cookies. */
	refresh(input: PersistentRefreshInput): Promise<Result<PersistentRefreshOutcome>>;
	/** Returns the request's live session, or refreshes it from the remember cookie. For page gates. */
	refreshFromRequest(
		request: Request,
		options?: { trustedOrigins?: string[] },
	): Promise<RequestRefresh>;
	/** The user's devices, newest first, including dormant ones. */
	list(userId: string, currentSessionId?: string): Promise<SessionFamilyView[]>;
	rename(userId: string, familyId: string, label: string): Promise<Result<{ familyId: string }>>;
	/** Ends one device and its session. */
	revoke(userId: string, familyId: string): Promise<Result<{ sessionId: string }>>;
	/** Ends every device except the one holding `keepSessionId`. Returns the count. */
	revokeOthers(userId: string, keepSessionId: string): Promise<number>;
	/** Ends every device of the user. Returns the count. */
	revokeAll(userId: string): Promise<number>;
	/** Ends the device whose current session is `sessionId`, if any. */
	revokeBySession(sessionId: string): Promise<void>;
	/** Turns remember off for a device. Its current session keeps working until it ends. */
	forget(userId: string, familyId: string): Promise<Result<{ sessionId: string }>>;
	/** Remembers a freshly issued session, for custom flows that return tokens in JSON. */
	remember(sessionToken: string, options?: RememberOptions): Promise<Result<RememberGrant>>;
}
