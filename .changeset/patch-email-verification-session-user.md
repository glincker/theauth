---
"@glinr/theauth": patch
---

Security fix: `theauth.emailVerification.handleRequest` served `POST /auth/verify-email/send` for the `userId` and `email` in the request body, so anyone could trigger verification mail for any user id or point the token at an address they control. The route now needs a session, acts on the session user (a body `userId` is ignored) and refuses an email that is not the one on that account. `createEmailVerificationModule` takes an optional fourth argument, the session manager, which `createTheAuth` supplies when `auth.session` is configured; without one the route answers 401. `POST /auth/verify-email/confirm` is unchanged.
