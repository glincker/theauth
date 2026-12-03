---
"@glinr/theauth-client": minor
"@glinr/theauth-react": minor
---

Client support for persistent sessions. `signIn` takes `{ remember }`, the session store has `refreshSession()`, `fetch()` and `isResolved()`, and `createSessionRefresher()` is available on its own. When the server answers `session_expired`, the client refreshes once (one request per tab, serialized across tabs) and retries once. Network errors and 5xx answers on refresh never sign the user out. Tabs now share sign in and sign out through `BroadcastChannel` or storage events; pass `tabs: { sync: false }` to turn that off. React adds `usePersistentSession()`, which shows nothing signed in until the session is known. A server without persistent sessions never sends `session_expired`, so no refresh requests are made against it.
