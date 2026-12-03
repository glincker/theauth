export type { SessionActivityConfig } from "./activity.js";
export type {
	AcrValue,
	AuthAssertion,
	AuthContext,
	AuthEvent,
	AuthMethod,
	AuthRequirement,
	AuthRequirementResult,
} from "./auth-context.js";
export {
	ACR,
	ACR_ORDER,
	acrList,
	authMethodsForSignIn,
	buildStepUpChallenge,
	evaluateAuthRequirement,
	resolveAuthContext,
	StepUpRequiredError,
} from "./auth-context.js";
export { UserBannedError } from "./banned.js";
export type { BaseUrlConfig, BaseUrlResolver } from "./base-url.js";
export { createBaseUrlResolver } from "./base-url.js";
export type { CookieOptions, SameSite } from "./cookie.js";
export {
	getCookie,
	parseCookies,
	parseCookiesFromRequest,
	resolveCookieSecure,
	serializeCookie,
	serializeCookieDeletion,
} from "./cookie.js";
export type {
	CachedSession,
	SessionCookieCache,
	SessionCookieCacheConfig,
} from "./cookie-cache.js";
export { createSessionCookieCache } from "./cookie-cache.js";
export type { ChunkedCookieOptions, ChunkedCookieWrite } from "./cookie-chunks.js";
export {
	COOKIE_MAX_BYTES,
	clearChunkedCookie,
	DEFAULT_CHUNK_BYTES,
	DEFAULT_MAX_CHUNKS,
	readChunkedCookie,
	serializeChunkedCookie,
} from "./cookie-chunks.js";
export type { CsrfValidationResult } from "./csrf.js";
export { generateCsrfToken, validateCsrfToken, validateOrigin } from "./csrf.js";
// Session freshness enforcement for sensitive operations
export type { SessionFreshnessConfig, SessionFreshnessModule } from "./freshness.js";
export { createSessionFreshnessModule } from "./freshness.js";
export type {
	CookieSessionConfig,
	CookieSessionManager,
	CreateSessionResult,
	ValidateSessionResult,
} from "./manager.js";
export { createCookieSessionManager } from "./manager.js";
export type { MultiSessionConfig, MultiSessionModule, SessionInfo } from "./multi-session.js";
export {
	buildSessionMetadata,
	createMultiSessionModule,
	MultiSessionLimitError,
} from "./multi-session.js";
export type * from "./persistent/index.js";
// Refresh token rotation and reuse detection
export type {
	AccessTokenPayload,
	RefreshError,
	RefreshHandleResult,
	RefreshResult,
	RefreshSessionConfig,
	SessionRefresher,
	SessionRefresherConfig,
} from "./refresh.js";
export { createSessionRefresher, RefreshTokenError } from "./refresh.js";
export type {
	Session,
	SessionConfig,
	SessionInvalidReason,
	SessionManager,
	SessionValidation,
} from "./session.js";
export { createSessionManager } from "./session.js";
export { buildSessionCookie } from "./session-cookie.js";
export type {
	StatelessCreateContext,
	StatelessIdentity,
	StatelessSession,
	StatelessSessions,
	StatelessSessionsConfig,
	StatelessTokens,
} from "./stateless.js";
export { createStatelessSessions } from "./stateless.js";
export type {
	ConsumeTokenOptions,
	ConsumeTokenResult,
	ConsumeTokenStatus,
	TokenFamily,
	TokenFamilyStore,
	TokenFamilyStoreOptions,
} from "./token-family.js";
export { createTokenFamilyStore, MAX_REUSE_GRACE_MS } from "./token-family.js";
