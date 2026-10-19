---
"@glinr/theauth": patch
---

Security fix: the headless `theauth.totp.handleRequest` routes (`/auth/2fa/setup`, `enable`, `verify`, `disable` and `backup-codes`) acted on the `userId` in the request body, so a caller could start two-factor setup for another user and try codes against another user's second factor. They now act on the user of the validated session (Bearer token or cookie) and answer 401 without one. A body `userId` is ignored. `createTotpModule` takes an optional third argument, the session manager, which `createTheAuth` supplies when `auth.session` is configured; without one the routes answer 401.
