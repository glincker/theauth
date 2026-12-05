---
"@glinr/theauth-email": major
---

Security fix, breaking over HTTP: `POST /auth/change-password` on the built-in `handleRequest` now requires a session (Bearer token or session cookie, issued by this module or by `sessionManager`) and changes that user's password. A `userId` in the body is ignored, and without a session the answer is 401. The route, and the same route on the `emailPassword()` plugin, now allow 10 attempts a minute and then answer 429. A password reset now reports the sessions it ends to `onRevoke`. The `changePassword(userId, ...)` function is unchanged.

This release is a major version so that it sorts above the 1.x maintenance release of this package.
