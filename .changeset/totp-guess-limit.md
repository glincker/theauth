---
"@glinr/theauth": minor
---

Security fix: authenticator and backup code guesses are now limited per user (default 5 per 300 seconds, `attemptLimit` to change it) on the headless TOTP routes, the `twoFactor()` plugin and the sign-in gate challenge. Over the limit the routes answer 429 `TOTP_RATE_LIMITED` with `Retry-After`. A correct code clears the count. Counts use the `rateLimit` secondary storage; configure a shared one when running several instances.
