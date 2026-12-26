# @glinr/theauth-nuxt

## 6.1.1

### Patch Changes

- ca021a0: Core 3.0.0. Adapters and plugins accept core 2.x and 3.x. The email and gateway packages need core 3.0.0 or later.

## 6.1.0

### Minor Changes

- 3b1bf09: Persistent sessions in the framework and storage adapters. Each framework adapter exports `refreshPageSession` for server rendered page gates, in the framework's own request and cookie types. `refreshFromRequest` now also returns the parsed cookies and the updated `Cookie` header, and `toWebRequest` takes `skipBody`. `multiSession.revokeOtherSessions` also ends remembered devices that have no live session.

  `@glinr/theauth-nextjs-auth` takes a `persistent` option for a theAuth backend: it carries the remember cookie through sign-in, refreshes from the middleware page gate and `createRefreshRouteHandler`, and forwards it on sign-out. Nothing changes without the option.

  The Prisma adapter has `TheAuthSessionFamily` and `TheAuthSessionFamilyToken` models matching migration 0016, with typed methods for them. Copy the models, migrate and regenerate the client to use them. Downgrading: older versions ignore both tables, so they can stay; drop `theauth_session_family_tokens` before `theauth_session_families` if you remove them, which signs remembered devices out.

  SQL Server: `applyMssqlSchema` creates the two tables on its next run. It never alters existing tables, and none are altered here.

## 6.0.0

### Major Changes

- a561306: Rebuild the Nuxt adapter as a thin wrapper around `createTheAuthHandler` from `@glinr/theauth/http`. The 833 line per-adapter dispatcher and router are gone, so the adapter serves every route core serves, including `POST /mcp/revoke`, `GET /mcp/jwks` and `POST /explain`.

  Added: `requireScope(theauth, { action, resource, clientIp? }, handler)`, a Nuxt event handler wrapper that sets `event.context.agent`. It answers 401 (`invalid_token`, `agent_not_found`, `agent_revoked`, `agent_expired`) or 403 (any other denial) with body `{ error: { code, message } }` and passes the agent on.

  Upgrade notes:

  - Removed the deprecated aliases `authNuxt` and `AuthNuxtOptions`. Use `theAuthNuxt` and `TheAuthNuxtOptions`.
  - `TheAuthNuxtOptions` is now the core handler options: `mcp`, `basePath`, `routes`, `maxBodyBytes` plus the shared security options (`authenticate`, `allowUnauthenticated`, `trustedProxy`, `rateLimit`, `trustedOrigins`, `csrf`). Existing option names keep working.
  - `POST /authorize/token` now answers 401 (not 403) for a revoked, expired or unknown agent or a bad token, and 403 for every other denial. A known path with the wrong method answers 405. Unexpected errors answer a fixed 500 message.
  - Request bodies above 1 MiB answer 413 (`maxBodyBytes`).
  - The Nuxt handler now streams the raw request body through h3 `toWebRequest` instead of re-serialising it as JSON, so form encoded bodies such as `POST /mcp/token` work.

## 5.1.0

### Minor Changes

- 988b17d: The remaining adapters now apply the same rate limits and cross-site write check as Express, Fastify and NestJS (`rateLimit`, `trustedOrigins`, `csrf`). The strict tier also matches when the adapter is mounted under a path prefix.

### Patch Changes

- 292ec38: Forward the `DPoP-Nonce` header on `/mcp/token` error responses so DPoP clients can complete the `use_dpop_nonce` retry, and allow the `DPoP` request header and expose `DPoP-Nonce` and `WWW-Authenticate` in the MCP CORS headers.

## 5.0.1

### Patch Changes

- 1fa2338: Scope management routes to the signed in owner when the default guard is used, and resolve the client IP through the trusted proxy helper.

## 5.0.0

### Major Changes

- 4e37e17: Security: the framework adapters no longer serve the management routes anonymously.

  BREAKING (adapters): `/agents`, `/delegations`, `/audit`, `/dashboard` and `POST /authorize` now require an authenticated caller. Pass `authenticate: (request) => ({ id }) | null` to the adapter, or configure `auth.session` on `createTheAuth` to accept any valid session. With neither, the adapter throws when it is created. For local development only, `allowUnauthenticated: true` restores the old behavior and logs a warning. `/authorize/token`, MCP, password reset, email verification and plugin routes are unchanged.

  Other fixes:

  - hono and fastify: plugin routes now work when the adapter is mounted under a prefix (`app.route("/x", theAuthHono(...))`, `register(plugin, { prefix })`) instead of returning 404.
  - core: `plugins: [magicLink(...)]` (and the email OTP, 2FA, passkey, API key and organization plugins) now create their tables, matching the config-key form.
  - core: new `createAdapterGuard` and `isProtectedAdapterPath` exports used by every adapter.
  - create-theauth-app: templates pin `@glinr/*` packages to the versions in this release instead of stale ranges, list `sql.js` (the driver behind `provider: "sqlite"`) and `zod`, and the hono-mcp template protects its management routes with an `ADMIN_API_KEY`. The next-saas catch-all route now passes the TheAuth instance to the adapter.

### Patch Changes

- 4e37e17: Edge case hardening and opt-in session features.

  - Security: single-use credentials (magic links, email OTP attempts and codes, one-time tokens, OAuth state, SIWE nonces) are claimed atomically, so concurrent requests cannot redeem the same one twice.
  - Security: the OAuth plugin links a provider login to an existing account by email only when the provider and the local account are both verified. Otherwise it returns 409. `linkAccount` refuses to move a provider account to a different user. New accounts store `emailVerified` from the provider instead of always true.
  - Security: `withRateLimit` and the OAuth proxy use the trusted proxy rules and ignore `x-forwarded-for` and `x-real-ip` by default. Behind a proxy, set `trustedProxy`.
  - Emails are normalized in one place across all email flows.
  - Express, NestJS and Nuxt adapters send each `Set-Cookie` as its own header. Express and NestJS plugin routes honor the mount prefix. Astro, Nuxt and SvelteKit dispatchers now serve plugin endpoints.
  - New and opt-in: session cookie cache, refresh token `reuseGracePeriod`, `allowedHosts` per-request base URL, `createStatelessSessions`, OIDC back-channel and RP-initiated logout helpers, shared SIWE nonce `storage`.

- Updated dependencies [4e37e17]
- Updated dependencies [4e37e17]
- Updated dependencies [4e37e17]
- Updated dependencies [4e37e17]
- Updated dependencies [4e37e17]
- Updated dependencies [36f15a3]
- Updated dependencies [4e37e17]
- Updated dependencies [4e37e17]
- Updated dependencies [4e37e17]
- Updated dependencies [4e37e17]
- Updated dependencies [20aafa0]
  - @glinr/theauth@0.7.0

## 4.0.0

### Minor Changes

- 0fa5b1e: Remove the legacy KavachOS naming. The deprecated `Kavach*` and `createKavach` exports are gone: use `TheAuth*` and `createTheAuth`. Environment variables are now `THEAUTH_*`, webhook headers `X-TheAuth-*`, cookies and the default API route use `theauth`, and database tables are `theauth_*` (existing `kavach_*` tables are renamed in place by `createTables`, no data is lost). `Auth*` aliases remain deprecated.

### Patch Changes

- 960fe89: Delegation requests whose permissions are not a subset of the parent's now return HTTP 400 with error code `DELEGATION_PERMISSION_SUBSET` instead of a 500. Core throws a typed `DelegationError` (codes `DELEGATION_PERMISSION_SUBSET` and `DELEGATION_DEPTH_EXCEEDED`) and every REST adapter maps it to a 400 using that code.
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
