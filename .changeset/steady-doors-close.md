---
"@glinr/theauth-email": minor
---

Changing a password now ends all of the user's sessions, including the one that made the change. This covers `changePassword`, `POST /auth/change-password` and the forced change through the sign-in gate.

- `changePassword` takes `{ request }` as a fourth argument. If that request presented one of the user's sessions, the result carries a replacement in `session` that expires no later than the old one. Otherwise `session` is `null`. Bearer token clients and direct callers must use `result.session.token`. Over HTTP the body includes `session.token` only for `Authorization: Bearer` requests.
- A caller who sent the session cookie gets it replaced or cleared, and the new token is left out of the response body.
- Replacing a core session needs the `@glinr/theauth` release that ships with this change. With an older core, `session` is `null` and the user signs in again.
- If revocation fails, the call fails.
- `createEmailAuth` accepts `sessionManager` (the plugin fills it in), so core sessions get their revocation fan-out. Without it the user's session rows are still deleted.
- Set `revokeSessionsOnPasswordChange: false` in the plugin config to keep existing sessions.
