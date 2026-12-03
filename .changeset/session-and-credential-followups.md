---
"@glinr/theauth": patch
"@glinr/theauth-email": patch
---

Security hardening of sessions and credentials:

- `clearUnverifiedCredentials` now also removes the email package password, TOTP records, API keys, OIDC provider codes and refresh tokens, JWT and rotating refresh tokens and trusted devices, and revokes the account's agents. Access tokens already issued by the OIDC or MCP servers still run out on their own.
- Revocation fan-out (`onRevoke`) now sees the sessions ended by a mailbox claim and by an email package password reset.
- The replacement session after a password change keeps the old session's metadata, such as `sid`. Core change password no longer sets a cookie for `Authorization: Bearer` callers, who read the token from the body.
- A custom `session.cookieName` is now used by plugin authentication, `/auth/session`, `/auth/sign-out`, adapter guards, OIDC logout and the passkey and OAuth plugin cookies.
- A forced password change rewrites every password store that has an account, and stays forced when one of them refuses the new password.
