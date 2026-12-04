---
"@glinr/theauth": patch
---

- `clearUnverifiedCredentials` now also deletes the account's stored OAuth access and refresh token rows and its token vault connections and consents. Signed access tokens already issued stay valid until they expire.
