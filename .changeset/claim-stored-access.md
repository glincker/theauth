---
"@glinr/theauth": patch
---

- The mailbox claim now also deletes the account's stored OAuth access and refresh token rows, publishes the user revocation watermark so issued MCP tokens stop validating, removes token vault connections and consents, and revokes the account's devices, device credentials and enrollment codes. Federation tokens already issued run out on their own.
