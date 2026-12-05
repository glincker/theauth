---
"@glinr/theauth": patch
---

Security fix, breaking over HTTP: starting TOTP enrolment on an account that already has two-factor authentication enabled (`POST /auth/2fa/setup` on `theauth.totp.handleRequest`, and `POST /auth/2fa/enroll` on the `twoFactor()` plugin) now needs a current TOTP code or an unused backup code as `code` in the body, and answers 403 `TOTP_ALREADY_ENABLED` without one. Restarting an enrolment that was never activated needs no code. The `totp.setup(userId)` function is unchanged: server code that calls it must check its own caller.
