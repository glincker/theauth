---
"@glinr/theauth-email": patch
---

Security fix, breaking over HTTP: `POST /auth/change-password` on the built-in `handleRequest` now requires a session (Bearer token or session cookie, issued by this module or by `sessionManager`) and changes that user's password. A `userId` in the body is ignored, and without a session the answer is 401. The route, and the same route on the `emailPassword()` plugin, now allow 10 attempts a minute and then answer 429. The `changePassword(userId, ...)` function is unchanged.
