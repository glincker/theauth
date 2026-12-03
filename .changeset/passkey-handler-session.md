---
"@glinr/theauth": patch
---

Security fix, breaking over HTTP: on `theauth.passkey.handleRequest` the routes `POST /auth/passkey/register/options`, `POST /auth/passkey/register/verify`, `GET /auth/passkey/credentials` and `DELETE /auth/passkey/credentials/:id` now require a session (Bearer token or session cookie) and act on its user. A `userId` in the body or query is ignored, and without a session the answer is 401. `userName` is still read from the body. `createPasskeyModule` takes an optional third argument, the session manager, which `createTheAuth` supplies when `auth.session` is configured. The login routes and the module functions are unchanged.
