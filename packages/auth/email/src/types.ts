/** Outcome of a gate evaluation (mirrors core `SignInGateDecision`). */
export type EmailGateDecision =
	| { action: "allow" }
	| { action: "password_change_required"; challenge: string; expiresAt: Date }
	| { action: "two_factor_required"; challenge: string; methods: string[]; expiresAt: Date };

/**
 * Structural view of the core sign-in gate (`ctx.signInGate`). Kept local so
 * this package does not need a newer core at type level.
 */
export interface EmailSignInGate {
	evaluate(input: {
		userId: string;
		method: "password";
		request?: Request;
	}): Promise<EmailGateDecision>;
	registerPasswordChanger(
		changer: (
			userId: string,
			newPassword: string,
		) => Promise<"changed" | "no_account" | { error: string }>,
	): void;
	registerPasswordCredentialCheck(check: (userId: string) => Promise<boolean>): void;
	onPasswordChanged(userId: string): Promise<void>;
}

export interface EmailSessionLimit {
	/** Maximum concurrent sessions per user (unset: no limit). */
	maxConcurrent?: number;
	/** `evict-oldest` (default) or `reject`. */
	onLimit?: "evict-oldest" | "reject";
}

export interface EmailReplacementSession {
	token: string;
	expiresAt: Date;
}

/** Structural view of the core session manager (`ctx.sessionManager`). */
export interface EmailSessionManager {
	readonly cookieName?: string;
	validate(token: string): Promise<{
		userId: string;
		expiresAt: Date;
		metadata?: Record<string, unknown>;
	} | null>;
	create(
		userId: string,
		metadata?: Record<string, unknown>,
		options?: { notAfter?: Date },
	): Promise<{ token: string; session: { id: string; expiresAt: Date } }>;
	revoke(sessionId: string): Promise<void>;
	revokeAll(userId: string): Promise<void>;
}

export interface EmailAuthConfig {
	/**
	 * Keep passkeys, linked providers, API keys, agents, sessions (and on reset, second factors)
	 * when a mailed link is the first proof of the address. Default: false.
	 */
	keepUnverifiedCredentials?: boolean;
	/**
	 * Revoke all of the user's sessions on a password change, including a forced one. A caller who
	 * presented a session gets a replacement. Default: true.
	 */
	revokeSessionsOnPasswordChange?: boolean;
	/**
	 * The core session manager, so core sessions can be recognised, replaced and revoked with
	 * their fan-out. The plugin fills this from `ctx.sessionManager`.
	 */
	sessionManager?: EmailSessionManager;
	/**
	 * Sign-in gate (forced password change, 2FA policy). The plugin fills this
	 * from `ctx.signInGate`; pass it explicitly when using `createEmailAuth`.
	 */
	signInGate?: EmailSignInGate;
	sessionLimit?: EmailSessionLimit;
	/** Send verification email. You provide the transport. */
	sendVerificationEmail: (email: string, token: string, url: string) => Promise<void>;
	sendResetEmail: (email: string, token: string, url: string) => Promise<void>;
	/** Receives the pending reset email, so a serverless host keeps running until it is sent. */
	waitUntil?: (promise: Promise<unknown>) => void;
	/** Base URL for verification/reset links (e.g., "https://app.example.com") */
	appUrl: string;
	password?: {
		minLength?: number; // default: 8
		maxLength?: number; // default: 128
		requireUppercase?: boolean; // default: false
		requireNumber?: boolean; // default: false
		requireSpecial?: boolean; // default: false
	};
	/** Verification token expiry in seconds (default: 86400 = 24h) */
	verificationExpiry?: number;
	/** Reset token expiry in seconds (default: 3600 = 1h) */
	resetExpiry?: number;
	/** Whether email verification is required before login (default: true) */
	requireVerification?: boolean;
	/** Issue a session at sign-up even while verification is required (default: false). */
	sessionBeforeVerification?: boolean;
}

export interface PasswordConfig {
	minLength: number;
	maxLength: number;
	requireUppercase: boolean;
	requireNumber: boolean;
	requireSpecial: boolean;
}

export interface EmailUser {
	id: string;
	email: string;
	name: string | null;
	emailVerified: boolean;
	createdAt: Date;
	updatedAt: Date;
}

export interface SignUpInput {
	email: string;
	password: string;
	name?: string;
}

export interface SignInInput {
	email: string;
	password: string;
}

export interface EmailAuthModule {
	/** `token` is empty and `verificationRequired` is true until the address is verified. */
	signUp: (
		input: SignUpInput,
	) => Promise<{ user: EmailUser; token: string; verificationRequired?: boolean }>;
	signIn: (
		input: SignInInput,
		context?: { request?: Request },
	) => Promise<{ user: EmailUser; session: { token: string; expiresAt: Date } }>;
	/** `passwordResetRequired` means a repeated sign-up used another password, so it was removed. */
	verifyEmail: (token: string) => Promise<{ verified: boolean; passwordResetRequired?: boolean }>;
	requestReset: (email: string) => Promise<void>;
	resetPassword: (token: string, newPassword: string) => Promise<{ success: boolean }>;
	changePassword: (
		userId: string,
		currentPassword: string,
		newPassword: string,
		context?: { request?: Request },
	) => Promise<{ success: boolean; session?: EmailReplacementSession | null }>;
	getUser: (userId: string) => Promise<EmailUser | null>;
	getUserByEmail: (email: string) => Promise<EmailUser | null>;
	handleRequest: (request: Request) => Promise<Response | null>;
}

export interface EmailAccountRow {
	id: string;
	userId: string;
	passwordHash: string;
	emailVerified: number; // 0 | 1 (SQLite boolean)
	verificationToken: string | null;
	verificationExpires: number | null; // unix timestamp ms
	resetToken: string | null;
	resetExpires: number | null; // unix timestamp ms
	createdAt: number; // unix timestamp ms
	updatedAt: number; // unix timestamp ms
}
