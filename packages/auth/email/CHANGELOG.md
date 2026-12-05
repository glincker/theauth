# @glinr/theauth-email

## 5.0.0

### Major Changes

- 0bc0cf5: Security fix, breaking over HTTP: `POST /auth/change-password` on the built-in `handleRequest` now requires a session (Bearer token or session cookie, issued by this module or by `sessionManager`) and changes that user's password. A `userId` in the body is ignored, and without a session the answer is 401. The route, and the same route on the `emailPassword()` plugin, now allow 10 attempts a minute and then answer 429. A password reset now reports the sessions it ends to `onRevoke`. The `changePassword(userId, ...)` function is unchanged.

  This release is a major version so that it sorts above the 1.x maintenance release of this package.

### Minor Changes

- 0bc0cf5: Changing a password now ends all of the user's sessions, including the one that made the change. This covers `changePassword`, `POST /auth/change-password` and the forced change through the sign-in gate.

  - `changePassword` takes `{ request }` as a fourth argument. If that request presented one of the user's sessions, the result carries a replacement in `session` that expires no later than the old one. Otherwise `session` is `null`. Bearer token clients and direct callers must use `result.session.token`. Over HTTP the body includes `session.token` only for `Authorization: Bearer` requests.
  - A caller who sent the session cookie gets it replaced or cleared, and the new token is left out of the response body.
  - This release requires `@glinr/theauth` 2.1.0 or later in the 2.x line. Upgrade both packages together.
  - If revocation fails, the call fails.
  - `createEmailAuth` accepts `sessionManager` (the plugin fills it in), so core sessions get their revocation fan-out. Without it the user's session rows are still deleted.
  - Set `revokeSessionsOnPasswordChange: false` in the plugin config to keep existing sessions.

### Patch Changes

- 0bc0cf5: - When someone signs up again for an unverified address with a different password, neither password is trusted any more. Using a verification link then removes the account's earlier credentials and returns `passwordResetRequired: true`. The owner sets a password through the reset flow, which also verifies the address. A normal sign-up and a repeated one with the same password work as before.
- 0bc0cf5: - Core and the email package now read each other's record of a repeated sign-up. Settling it in the email package also clears the account's core credentials, so upgrade both packages together.
  - `createEmailAuth` refuses Postgres, MySQL and D1 databases with a clear error. It needs a synchronous SQLite driver.

## 4.1.1

### Patch Changes

- 96ae5ef: Widen the `@glinr/theauth` peer range from `<2.0.0` to `<3.0.0` so these packages install next to core 2.x without a peer warning.
- 6bdec47: Email and password in core. A new top-level `emailPassword` config key stores a real email in `users.email` and serves `POST /auth/email/sign-up`, `/sign-in`, `/verify`, `/resend-verification`, `/forgot-password`, `/reset-password` and `/change-password` from `createTheAuthHandler`. It reuses the username credential table, hashing, lockout and sign-in gate, and issues ordinary core sessions with the session cookie. Verification is on by default (it needs `emailVerification`): sign-up creates no session, sign-in answers `EMAIL_NOT_VERIFIED` only after the password checks out, and a sign-up for a taken address answers like a new one and never attaches a password to the existing user. A completed password reset marks the address verified.

  Client bindings: `emailPassword: true` on the session store, React `managed`, the Vue plugin, the Svelte client, the Expo provider config and the Electron provider points them at the new routes. Sign-up now reports `verificationRequired`, failed results carry the server `code`, and the store, React (`useEmailPassword`), Vue and Svelte expose `verifyEmail`, `resendVerification`, `requestPasswordReset` and `resetPassword`. React `signUp` resolves to `data: { verificationRequired }` instead of `data: undefined`. `@glinr/theauth-react` also splits `context.tsx` into smaller files with no behavior change.

  Fixes: `emailVerification` alone no longer fails with "no such table" (the one-time token table is now created for it). `@glinr/theauth-email` is deprecated: its sign-in token is not a core session (`GET /auth/session` answers 401, no cookie is set) and its sign-up returned a session token before verification. Use `emailPassword`.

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
