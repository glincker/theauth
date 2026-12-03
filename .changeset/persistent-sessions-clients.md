---
"@glinr/theauth-client": minor
"@glinr/theauth-react": minor
---

Client support for persistent sessions. `signIn` takes `{ remember }`, the session store has `refreshSession()`, `fetch()` and `isResolved()`, and `createSessionRefresher()` is available on its own. When the server answers `session_expired`, the client refreshes once (one request per tab, serialized across tabs) and retries once. Network errors and 5xx answers on refresh never sign the user out. Tabs now share sign in and sign out through `BroadcastChannel` or storage events; pass `tabs: { sync: false }` to turn that off. React adds `usePersistentSession()`, which shows nothing signed in until the session is known. A server without persistent sessions never sends `session_expired`, so no refresh requests are made against it.

`createTheAuthGoClient` takes `remember` on `login`, `signup` and `passkeys.login`, and refreshes and retries once on `session_expired` for cookie requests. `createSessionRefresher` takes `refreshPath` and reads the theauth-go error shape. `useLogin` and `usePasskeys().login` pass `remember` on. External provider mode adds the choice to the login redirect, refreshes when the user route answers `session_expired`, and exposes `refreshSession` and `authFetch` when `refreshPath` is set.
