"use client";

export type { RefreshSessionResult, SignInOptions, TabOptions } from "@glinr/theauth-client";
export type { AuthProviderProps, TheAuthProviderProps } from "./context.js";
export {
	AuthContext,
	AuthProvider,
	TheAuthContext,
	TheAuthProvider,
	useAuthContext,
	useTheAuthContext,
} from "./context.js";

export {
	useAgents,
	useEmailPassword,
	useRotateSession,
	useSession,
	useSignIn,
	useSignOut,
	useSignUp,
	useUser,
} from "./hooks.js";
export type { PersistentSessionStatus } from "./persistent.js";
export { usePersistentSession } from "./persistent.js";

export type {
	ActionResult,
	AuthAgent,
	AuthContextValue,
	AuthPermission,
	AuthSession,
	AuthUser,
	CreateAgentInput,
	ExternalAuthConfig,
	ManagedAuthConfig,
	RotateErrorCode,
	RotateResult,
	RotateRetryConfig,
	RotationStatus,
	SignUpData,
	TheAuthAgent,
	TheAuthContextValue,
	TheAuthPermission,
	TheAuthSession,
	TheAuthUser,
} from "./types.js";
