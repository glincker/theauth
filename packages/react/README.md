# @glinr/theauth-react

[npm](https://www.npmjs.com/package/@glinr/theauth-react) · [Source](https://github.com/glincker/theauth/tree/main/packages/react) · [Docs](https://docs.theauth.dev/react) · [All packages](https://github.com/glincker/theauth#packages)

React provider and hooks for theAuth authentication.

[![npm](https://img.shields.io/npm/v/@glinr/theauth-react?style=flat-square)](https://www.npmjs.com/package/@glinr/theauth-react)

Part of [theAuth](https://theauth.dev), open-source auth for AI agents and humans. Docs: [docs.theauth.dev](https://docs.theauth.dev).

## Install

```bash
npm install @glinr/theauth-react
```

## Usage

Wrap your app with `TheAuthProvider`, then use hooks anywhere in the tree.

```tsx
import { TheAuthProvider, useSession, useUser, useSignIn, useSignOut } from '@glinr/theauth-react';

function App() {
  return (
    <TheAuthProvider apiUrl="https://auth.yourapp.com" tenantId="your-tenant-id">
      <Dashboard />
    </TheAuthProvider>
  );
}

function Dashboard() {
  const { session, isLoading } = useSession();
  const { user } = useUser();
  const { signIn } = useSignIn();
  const { signOut } = useSignOut();

  if (isLoading) return <p>Loading...</p>;
  if (!session) return <button onClick={() => signIn({ email, password })}>Sign in</button>;

  return (
    <div>
      <p>Welcome, {user?.email}</p>
      <button onClick={signOut}>Sign out</button>
    </div>
  );
}
```

## Exports

- `TheAuthProvider`: context provider, wrap your app root
- `useSession`: current session and loading state
- `useUser`: authenticated user object
- `useSignIn`: sign-in action
- `useSignOut`: sign-out action
- `useSignUp`: sign-up action
- `useAgents`: manage AI agents for the current user
- `useRotateSession`: trigger / observe access-token rotation (v0.5+)
- `useTheAuthContext`: raw context access

## Persistent sessions

`usePersistentSession()` is for apps with `auth.session.persistent` on the server. While `status` is `loading`, `user` and `session` are null, so a cached sign in does not flash before the server confirms it.

```tsx
const { status, user, signIn, fetch: authFetch } = usePersistentSession();

if (status === "loading") return <Spinner />;
await signIn(email, password, { remember: keepMeSignedIn });
```

Use it with `<TheAuthProvider managed={{ emailPassword: true }}>`. `authFetch` refreshes and retries once when the session has expired.

With external auth, `signIn(..., { remember })` adds `remember=1` or `remember=0` to the login redirect. Set `refreshPath: "/auth/session/refresh"` (under your `apiUrl` mount) for a theAuth or theauth-go backend: when `mePath` answers `session_expired` the provider refreshes once and reads it again, and a network error or 5xx keeps the user as it was. `refreshSession` and `authFetch` are available whenever `refreshPath` is set. Tabs refresh independently here, which the server's grace window covers.

The TanStack Query hooks below get the same retry from `createTheAuthGoClient`, and `useLogin()` and `usePasskeys().login` take `remember`.

## TanStack Query hooks (theauth-go)

Import from `@glinr/theauth-react/query`. Requires `@tanstack/react-query` v5 (optional peer, not loaded by the main entry).

```tsx
import { createTheAuthGoClient } from "@glinr/theauth-client";
import { TheAuthQueryProvider, useLogin, useSession } from "@glinr/theauth-react/query";

const client = createTheAuthGoClient({ baseUrl: "https://api.example.com" });

// <QueryClientProvider><TheAuthQueryProvider client={client}>...
function Login() {
  const login = useLogin();
  const onSubmit = async () => {
    const out = await login.mutateAsync({ email, password });
    if (out.status === "mfa_required") showTotpStep();
  };
}
```

- `useSession()`: user or `null` (401 is not an error)
- `useLogin()`, `useLogout()`
- `usePasskeys()`: `list`, `register`, `rename`, `remove`, `login`, `isSupported`
- `useTotp()`: `enrollBegin`, `enrollFinish` (returns recovery codes), `verify`, `recovery`, `disable`, `regenerateRecoveryCodes`; `useTotpStatus()` for enrolled and codes remaining
- `useSessions()`: `list`, `revoke(id)`, `revokeOthers`, plus `current` and `revokeCurrent`
- `useStepUp()`: `verify({ method, ... })` and `passkey()`; run after a `auth.recent_auth_required` error, then retry
- `useApiTokens({ all?, ownerId?, kind? })`: `list` (kind `personal` or `agent`, filtered client-side from one cached fetch), `mint` (raw secret is in the mint result only), `revoke`; tokens carry `kind`, `agentName`, `delegatedBy`
- `useAgentTokens()`: agent-only `list`, `mint({ name, abilities, agentName, expiresIn? })`, `revoke`
- `useDeviceApproval(userCode)`: `info` (idle until a code is set), `approve(abilities?)`, `deny` for a verification page
- `useBootstrapStatus()`, `useSignup()` (accepts `setupToken`), `useChangePassword()`
- `authKeys`: query key factory for manual invalidation

Failures are `AuthQueryError` with a stable `code` (for example `rate_limited`, `account_locked`, `auth.recent_auth_required`, `PASSKEY_UNSUPPORTED`); throttles also carry `retryAfter` seconds. Map codes to your own copy, the hooks return no prose.

## External mode with rotation (v0.5+)

When theAuth sits behind another auth API (Java/Go/Python), you can run the
provider in **external mode**. Pass an `external` config object instead of
relying on the local managed flow. Set `refreshPath` to opt into the rotation
loop: proactive refresh, exponential-backoff retries, online/offline
recovery, and reuse-detection callbacks all come along for the ride.

```tsx
import { TheAuthProvider, useRotateSession } from "@glinr/theauth-react";

function App() {
  return (
    <TheAuthProvider
      external={{
        apiUrl: "https://api.example.com",
        mePath: "/api/auth/me",
        loginPath: "/auth/github",
        logoutPath: "/auth/logout",

        // ── v0.5 rotation ──────────────────────────────────────
        refreshPath: "/auth/refresh",
        proactiveRefreshLeadMs: 120_000, // rotate 2 min before expiry
        retry: {
          maxRetries: 3,
          initialDelayMs: 1_000,
          backoffMultiplier: 2,
          maxDelayMs: 10_000,
          requestTimeoutMs: 15_000,
        },

        onAuthError: (code) => {
          // Auth-class failures: send the user back to login.
          if (code === "token_reuse" || code === "family_revoked") {
            window.location.href = "/login?reason=security";
            return;
          }
          window.location.href = "/login";
        },

        onSessionRotated: () => {
          // Refetch authenticated queries with whatever client you use.
          // Apollo example (framework-agnostic, adapt for TanStack Query, urql, etc.):
          //   apolloClient.refetchQueries({ include: "active" });
        },
      }}
    >
      <Dashboard />
    </TheAuthProvider>
  );
}

function RotateButton() {
  const { rotate, status, isOnline } = useRotateSession();
  return (
    <button onClick={() => rotate()} disabled={!isOnline || status === "rotating"}>
      {status === "rotating" ? "Refreshing…" : "Refresh session"}
    </button>
  );
}
```

### How rotation behaves

- **Single-flight.** Concurrent `rotate()` calls join one in-flight request.
- **Proactive.** When the access token's expiry is known, a timer fires
  `proactiveRefreshLeadMs` before it lapses. On mount, if the cached expiry
  is already inside the lead window, rotation runs immediately. Set
  `proactiveRefreshLeadMs: 0` to disable proactive rotation entirely (manual
  `rotate()` calls still work).
- **Retry policy.** Network failures and `5xx` responses are retried with
  exponential backoff (defaults: 1s → 2s → 4s, capped at 10s, 15s timeout
  per attempt). `401` responses are **not** retried, they fire `onAuthError`.
- **Offline-aware.** While `navigator.onLine` is false, rotations short-circuit
  and the next `online` event triggers one rotation if anything was queued.
  Otherwise the existing schedule resumes against the known expiry.
- **SSR-safe.** All browser APIs are guarded; rotation is a no-op on the server.

### Backend contract

The endpoint at `refreshPath` is expected to:

- Accept `POST` with `credentials: "include"` (httpOnly refresh-token cookie).
- Return **200** with a JSON body `{ "accessTokenExpiresAt": "<ISO8601>" }`
  on success. New cookies (refresh + access) should be set via `Set-Cookie`.
- Return **401** with `{ "error": "<code>" }` on failure, where `<code>` is
  one of: `token_missing`, `token_not_found`, `token_expired`, `token_reuse`,
  `family_revoked`, `absolute_timeout`. Use `errorCodeMap` if your backend
  emits different strings.

The `@glinr/theauth` package's `createSessionRefresher()` handler implements
this contract verbatim.

### Migrating from a hand-rolled refresh loop

If you have a bespoke refresher (e.g. `token-refresh-service.ts`):

1. Delete the in-app retry/queue/timer code.
2. Add `refreshPath` and `onAuthError` to your `<TheAuthProvider external>` config.
3. Optional: pass `onSessionRotated` to refetch your data layer.
4. Replace direct `triggerRefresh()` calls with `useRotateSession().rotate()`.

## Docs

[https://docs.theauth.dev](https://docs.theauth.dev)

## Community

[![Discord](https://img.shields.io/discord/829168897080557579?style=flat-square&logo=discord&logoColor=white&label=discord&color=5865F2)](https://discord.gg/Ar5pcaZB99)

Questions and help in the `#theauth` forum on the [GLINR Discord](https://discord.gg/Ar5pcaZB99).

## License

MIT

<!-- theauth:links -->
## Learn more

- [React guide](https://docs.theauth.dev/react)
- [UI components](https://docs.theauth.dev/ui-components)
- [All packages](https://github.com/glincker/theauth#packages)
- [GitHub Discussions](https://github.com/glincker/theauth/discussions) for questions
- [Report a security issue](https://github.com/glincker/theauth/blob/main/SECURITY.md)
