---
"@glinr/theauth-nextjs-auth": patch
---

Security fix: the session cache cookie was unsigned JSON and `getServerSession` returned it without asking the backend, so anyone could write the cookie by hand and be treated as any user or role. The cache is now HMAC-SHA256 signed and bound to the session token, and it is used only when you pass the new optional `secret` option (at least 32 characters, server-only, for example `openssl rand -base64 48`). Without `secret` the cache cookie is ignored and `getServerSession` asks the backend every time, which is safe but makes one extra backend call per render pass. `getServerSession` also returns null without a session token regardless of other cookies. Old unsigned cache cookies are ignored. Nothing else changes in this patch: `secret` is not required here, and the cookie, CSRF and middleware changes stay in the next major version.
