---
"@glinr/theauth": patch
---

Security fix: the `passkey()` plugin routes `POST /auth/passkey/register/options` and `POST /auth/passkey/register/verify` preferred a `userId` from the request body over the signed-in user, so any signed-in user could register a passkey on another account. They now register only on the session user and answer 403 when the body names someone else. Sending your own id still works.
