---
"@glinr/theauth": minor
---

Changing a password now ends all of the user's sessions, including the one that made the change. This covers username change-password and the forced change through the sign-in gate.

- A caller who presented a session gets a replacement in `result.session`, and the HTTP handler sets its cookie. It expires no later than the session it replaces. The HTTP body includes `session.token` only for `Authorization: Bearer` requests, and those clients must switch to it. Cookie callers get the token in the cookie only.
- Direct callers of `changePassword` must pass `{ request }` and use `result.session`. Without a session on the request `session` is `null`, and the HTTP handler clears the cookie.
- Sessions are revoked before and after the new password is stored. If revocation fails, the call throws.
- Set `username.revokeSessionsOnPasswordChange` to `false` to keep existing sessions.
- `session.create` accepts a `notAfter` option that caps the new session's expiry.

When `baseUrl` is unset, the `Secure` attribute on cookies from the username, sign-in gate, passkey and OAuth handlers is now decided from the request and `trustedProxy`. It is left off only for plain http on a loopback host, so plain http on a non loopback host without `baseUrl` now gets `Secure` cookies, which browsers will not store. Serve over https, or set an explicit `http://` `baseUrl` to keep cookies without `Secure`.
