---
"@glinr/theauth": minor
---

Adds opt-in persistent sessions ("keep me signed in") under `auth.session.persistent`. A sign-in that sends `remember: true` (or `rememberMe`) gets a long-lived remember cookie next to the normal session cookie. When the session ends, `POST /auth/session/refresh` trades the remember cookie for a new session and a rotated remember token. Rotations are deterministic, so parallel tabs and several instances get identical cookies; a reused old token ends the whole device sign-in. Devices can be listed, renamed, forgotten and revoked through `GET`, `PATCH` and `DELETE /auth/session-families` and `auth.persistentSessions`. When persistent sessions are on and a request carries a remember cookie, an expired session answers with the code `session_expired` so clients know to refresh once and retry. Migration 0016 creates two new tables and runs only when the feature is enabled. Nothing changes when `auth.session.persistent` is not set.

The choice also works on sign-in routes that answer with the session token in JSON: `handleRequest` of the username, magic link, email code and phone modules, and the magic link, email code, One Tap and native app exchange routes of the plugins. These set the remember cookie only, so there is no need to call `persistentSessions.remember()` as well. Send POST requests as `application/json`. A POST whose `Origin` or `Referer` is not your `baseUrl`, the request origin or a trusted origin sets no remember cookie. A GET magic link verify takes `remember` from the query only on a request from your own origin. A link opened from an email uses the choice made when the link was requested in the same browser.

Things to check when you turn it on:

- Startup fails when `persistent.idleTimeoutMs` is not longer than the session `maxAge`.
- `admin.unbanUser` and SCIM reactivation fail, and the user stays disabled, if their remembered devices cannot be ended.
- A SCIM `PATCH` with `active: false` that leaves the ban flag off answers with an error if remembered devices cannot be ended, so the identity provider retries. Sessions and MCP access are still revoked on that attempt.
