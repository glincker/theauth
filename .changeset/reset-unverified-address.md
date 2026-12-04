---
"@glinr/theauth": patch
"@glinr/theauth-email": patch
---

New opt-in: with clearUnverifiedCredentials on, a password reset on a never-verified address removes the account's other sign-in methods, API keys, agents, trusted devices and sessions. Authenticator apps and backup codes are kept. Off by default. Turn it on if users can add sign-in methods before verifying.
