import type { RefreshSessionResult } from "@glinr/theauth-client";
import { useContext } from "react";
import { TheAuthContext } from "./auth-context.js";
import { useSignIn } from "./hooks.js";

export type PersistentSessionStatus = "loading" | "authenticated" | "unauthenticated";

const unavailable = async (): Promise<RefreshSessionResult> => ({
	success: false,
	error: "Not available with external auth",
	status: 0,
	sessionEnded: false,
});

const plainFetch: typeof fetch = (...args) => fetch(...args);

/**
 * Session state for "keep me signed in". `user` and `session` stay null while `status` is
 * `loading`, so a cached sign in never renders before the server has confirmed it.
 *
 * @example
 * ```tsx
 * const { status, signIn } = usePersistentSession();
 * if (status === "loading") return <Spinner />;
 * await signIn(email, password, { remember: keepMeSignedIn });
 * ```
 */
export function usePersistentSession() {
	const ctx = useContext(TheAuthContext);
	if (!ctx) {
		throw new Error("usePersistentSession must be used inside <TheAuthProvider>");
	}
	const { signIn, isLoading: isSigningIn, error } = useSignIn();
	const loading = ctx.isLoading || ctx.isResolved === false;
	const session = loading ? null : ctx.session;
	const status: PersistentSessionStatus = loading
		? "loading"
		: session
			? "authenticated"
			: "unauthenticated";

	return {
		status,
		session,
		user: loading ? null : ctx.user,
		isAuthenticated: status === "authenticated",
		isLoading: loading,
		signIn,
		isSigningIn,
		error,
		signOut: ctx.signOut,
		refreshSession: ctx.refreshSession ?? unavailable,
		/** `fetch` that refreshes and retries once when the server answers `session_expired`. */
		fetch: ctx.authFetch ?? plainFetch,
	};
}
