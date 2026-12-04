# Changelog

## 0.2.1

### Patch Changes

- cca307b: Security fix: the session cache cookie was unsigned JSON and `getServerSession` returned it without asking the backend, so anyone could write the cookie by hand and be treated as any user or role. The cache is now HMAC-SHA256 signed and bound to the session token, and it is used only when you pass the new optional `secret` option (at least 32 characters, server-only, for example `openssl rand -base64 48`). Without `secret` the cache cookie is ignored and `getServerSession` asks the backend every time, which is safe but makes one extra backend call per render pass. `getServerSession` also returns null without a session token regardless of other cookies. Old unsigned cache cookies are ignored. Nothing else changes in this patch: `secret` is not required here, and the cookie, CSRF and middleware changes stay in the next major version.

## 0.2.0

### Minor Changes

- 0fa5b1e: Remove the legacy KavachOS naming. The deprecated `Kavach*` and `createKavach` exports are gone: use `TheAuth*` and `createTheAuth`. Environment variables are now `THEAUTH_*`, webhook headers `X-TheAuth-*`, cookies and the default API route use `theauth`, and database tables are `theauth_*` (existing `kavach_*` tables are renamed in place by `createTables`, no data is lost). `Auth*` aliases remain deprecated.

All notable changes to `@glinr/theauth-nextjs-auth` will be documented in this file.

This file follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Changed

- **`createSignOutHandler`** replaces `createSignOutAction` as the primary export name. The previous implementation inlined a `"use server"` directive inside the returned function body, which caused a Next.js build error when the adapter was reachable from any client-component graph (`It is not allowed to define inline "use server" annotated Server Actions in Client Components`). The new implementation returns a plain `async function` with no inline directive. Consumers must wrap it in their own `"use server"` file — see README §4 Sign out.
- `createSignOutAction` is retained as a **deprecated alias** for one release cycle and will be removed in v0.2.

## [0.1.0] — 2026-05-02

### Added

New package — initial release.

**What it is:** A focused Next.js (14/15/16) adapter for projects whose auth backend lives elsewhere (Spring, Rails, Hono, Go, etc.). Distinct from `@glinr/theauth-nextjs` which bundles the agent-management runtime; this package covers the "I already have a backend, just give me cookie + session + refresh on the FE" case.

**Server-side API (from main import):**

- `createAuthConfig<TUser>()` — typed factory. Pass `backendUrl`, `appUrl`, `endpoints`, `cookies.sessionPrefix`, and a `mapUser` function; get a fully typed config used by every other helper.
- `getServerSession(config)` — React.cache memoized + cookie-cached (5 min default TTL, configurable, disable by setting `sessionCacheTtlMs: 0`). Reads from the cookie cache first; falls back to the `/me` endpoint.
- `refreshSession(config)` — proactive token rotation. Calls the `/refresh` endpoint, writes the new token into cookies.
- `fetchWithRefresh(config, url, init?)` — drop-in `fetch` wrapper that retries once on 401 after attempting `refreshSession`.
- `graphqlWithRefresh(config, query, variables?)` — same retry logic wired for GraphQL.
- `buildAuthHeaders(config)` — server-safe header builder (reads the access-token cookie on the server; does not touch `document.cookie`).
- `buildClientHeaders()` — client-safe header builder (reads `document.cookie`; safe to call from Client Components).
- `createSignOutAction(config)` — returns a Next.js Server Action factory that calls the backend `/logout` endpoint and clears all session cookies.

**Edge-runtime middleware (from `/middleware` sub-export):**

- `withAuth(config, options?)` — wraps your Next.js middleware function. Checks for the session cookie and redirects to `signInUrl` if absent. Edge-runtime safe (no Node-only APIs).

**Cookie policy:**

- Production: cookies are named `__Host-{prefix}-token` (Secure, SameSite=Lax, no Domain attribute — required by the `__Host-` prefix spec).
- Development: plain `{prefix}-token` names (browsers reject `__Host-` without Secure on HTTP localhost).

**Test coverage:** 26 tests across three suites (jwt: 9, cookies: 11, refresh: 6).

**Build output:** 12.77 KB main bundle, 5.51 KB middleware sub-export (ESM only, tree-shakeable).

[0.1.0]: https://github.com/glincker/theauth/releases/tag/%40theauth%2Fnextjs-auth%400.1.0
