---
"@glinr/theauth": patch
---

Security fix: `theauth.username.handleRequest` served `POST /auth/username/change-username` and `POST /auth/username/change-password` for the `userId` sent in the request body and never checked a session, so anyone who knew a user id could rename that account or probe its password. Both routes now act only on the user of the validated session (Bearer token or session cookie) and answer 401 without one. A `userId` in the body is ignored. Clients that called these routes without a session must now send the session token. `SessionManager` also exposes its `cookieName`.
