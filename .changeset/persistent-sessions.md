---
"@glinr/theauth": minor
---

Adds opt-in persistent sessions ("keep me signed in") under `auth.session.persistent`. A sign-in that sends `remember: true` (or `rememberMe`) gets a long-lived remember cookie next to the normal session cookie. When the session ends, `POST /auth/session/refresh` trades the remember cookie for a new session and a rotated remember token. Rotations are deterministic, so parallel tabs and several instances get identical cookies; a reused old token ends the whole device sign-in. Devices can be listed, renamed, forgotten and revoked through `GET`, `PATCH` and `DELETE /auth/session-families` and `auth.persistentSessions`. When persistent sessions are on and a request carries a remember cookie, an expired session answers with the code `session_expired` so clients know to refresh once and retry. Migration 0016 creates two new tables and runs only when the feature is enabled. Nothing changes when `auth.session.persistent` is not set.
