# @glinr/theauth-email

## 4.2.0

### Minor Changes

- 979e343: Changing a password now ends all of the user's sessions, including the one that made the change. This covers `changePassword`, `POST /auth/change-password` and the forced change through the sign-in gate.

  - `changePassword` takes `{ request }` as a fourth argument. If that request presented one of the user's sessions, the result carries a replacement in `session` that expires no later than the old one. Otherwise `session` is `null`. Bearer token clients and direct callers must use `result.session.token`. Over HTTP the body includes `session.token` only for `Authorization: Bearer` requests.
  - A caller who sent the session cookie gets it replaced or cleared, and the new token is left out of the response body.
  - This release requires `@glinr/theauth` 1.3.0 or later in the 1.x line. Upgrade both packages together.
  - If revocation fails, the call fails.
  - `createEmailAuth` accepts `sessionManager` (the plugin fills it in), so core sessions get their revocation fan-out. Without it the user's session rows are still deleted.
  - Set `revokeSessionsOnPasswordChange: false` in the plugin config to keep existing sessions.

### Patch Changes

- 4966841: Security fix, breaking over HTTP: `POST /auth/change-password` on the built-in `handleRequest` now requires a session (Bearer token or session cookie, issued by this module or by `sessionManager`) and changes that user's password. A `userId` in the body is ignored, and without a session the answer is 401. The route, and the same route on the `emailPassword()` plugin, now allow 10 attempts a minute and then answer 429. The `changePassword(userId, ...)` function is unchanged.
- 70bc1ab: - When someone signs up again for an unverified address with a different password, neither password is trusted any more. Using the verification link then removes the stored password, ends the account's sessions and returns `passwordResetRequired: true`. The owner sets a password through the reset flow, which also verifies the address. A normal sign-up and a repeated one with the same password work as before.
- b2278b0: Security hardening of sessions and credentials:

  - `clearUnverifiedCredentials` now also removes the email package password, TOTP records, API keys, OIDC provider codes and refresh tokens, JWT and rotating refresh tokens and trusted devices, and revokes the account's agents. Access tokens already issued by the OIDC or MCP servers still run out on their own.
  - Revocation fan-out (`onRevoke`) now sees the sessions ended by a mailbox claim and by an email package password reset.
  - The replacement session after a password change keeps the old session's metadata, such as `sid`. Core change password no longer sets a cookie for `Authorization: Bearer` callers, who read the token from the body.
  - A custom `session.cookieName` is now used by plugin authentication, `/auth/session`, `/auth/sign-out`, adapter guards, OIDC logout and the passkey and OAuth plugin cookies.
  - A forced password change rewrites every password store that has an account, and stays forced when one of them refuses the new password.

- e9d5606: - Core and the email package now read each other's record of a repeated sign-up. Settling it in the email package also clears the account's core credentials, so upgrade both packages together.
  - `createEmailAuth` refuses Postgres, MySQL and D1 databases with a clear error. It needs a synchronous SQLite driver.

## 4.1.0

### Minor Changes

- 292ec38: Email and password sign-in now consults the core sign-in gate when the core exposes `ctx.signInGate`: a forced password change answers 403 `PASSWORD_RESET_REQUIRED` with a challenge, and a required second factor answers `{ twoFactorRequired: true, challenge }`. A completed password reset clears the forced change flag, and any password change revokes trusted devices. `auth.session.maxConcurrent` and `onLimit` are honored for sessions this package creates. `createEmailAuth` accepts `signInGate` and `sessionLimit` directly.

## 4.0.0

### Minor Changes

- 0fa5b1e: Remove the legacy KavachOS naming. The deprecated `Kavach*` and `createKavach` exports are gone: use `TheAuth*` and `createTheAuth`. Environment variables are now `THEAUTH_*`, webhook headers `X-TheAuth-*`, cookies and the default API route use `theauth`, and database tables are `theauth_*` (existing `kavach_*` tables are renamed in place by `createTables`, no data is lost). `Auth*` aliases remain deprecated.

### Patch Changes

- Updated dependencies [960fe89]
- Updated dependencies [dfd31f9]
- Updated dependencies [5e53bdb]
- Updated dependencies [0fa5b1e]
- Updated dependencies [9861742]
  - @glinr/theauth@0.6.0

## 3.0.3

### Patch Changes

- Updated dependencies
  - @glinr/theauth@0.5.0

## 3.0.2

### Patch Changes

- Updated dependencies
  - theauth@0.4.2

## 3.0.1

### Patch Changes

- Updated dependencies
  - theauth@0.4.1

## 3.0.0

### Patch Changes

- Updated dependencies
  - theauth@0.4.0

## 2.0.0

### Patch Changes

- Updated dependencies
  - theauth@0.3.0

## 1.0.0

### Major Changes

- 94804ec: Launch wave B: explicit major alignment for adapters/plugins after core moves to the 0.1 line.

  Why major:

  - These packages are pre-1.0 and depend on core package version semantics.
  - Core 0.0.x -> 0.1.x is treated as breaking for dependent package versioning.

  Operator notes:

  - Publish this wave separately from the core/client 0.1.0 wave.
  - Keep `@glinr/theauth-dashboard` on its independent track.

### Patch Changes

- Updated dependencies [94804ec]
  - theauth@0.1.0
