---
"@glinr/theauth": patch
---

Fix four single use values that could be spent twice by concurrent requests: the OIDC provider authorization code, the OIDC provider refresh token, the JWT session refresh token and the passkey challenge. Each claim is now one conditional update or delete whose changed row count decides the winner, so the losing request gets `CODE_ALREADY_USED`, `REFRESH_TOKEN_REVOKED`, `REFRESH_TOKEN_USED` or `CHALLENGE_NOT_FOUND`.
