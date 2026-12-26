---
"@glinr/theauth": major
---

- SCIM PATCH that does not write `active` no longer ends sessions or revokes agents of a user whose temporary ban has expired.
- The sign-in gate uses the `twoFactor()` plugin's TOTP options, including `attemptStorage` and `allowCodeReuse`.
- `POST /auth/reset-password/otp` answers 400 for a locked code, the same as for an unknown address. `requestResetOtp` hands the send to `waitUntil` when you set it.
