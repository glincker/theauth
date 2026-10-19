---
"@glinr/theauth": patch
---

Revoke the user's refresh tokens for the same client when an already rotated OIDC provider refresh token is presented again (RFC 9700 section 4.14.2). Before, the replayed token was refused but a newer token from the same chain stayed valid. Because 1.x has no family id column, the family is every refresh token of that user and client, so a replay also signs that user out of the client's other devices.
