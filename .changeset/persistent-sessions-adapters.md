---
"@glinr/theauth": minor
"@glinr/theauth-astro": minor
"@glinr/theauth-express": minor
"@glinr/theauth-fastify": minor
"@glinr/theauth-hono": minor
"@glinr/theauth-nestjs": minor
"@glinr/theauth-nextjs": minor
"@glinr/theauth-nextjs-auth": minor
"@glinr/theauth-nuxt": minor
"@glinr/theauth-solidstart": minor
"@glinr/theauth-sveltekit": minor
"@glinr/theauth-tanstack": minor
"@glinr/theauth-prisma": minor
---

Persistent sessions in the framework and storage adapters. Each framework adapter exports `refreshPageSession` for server rendered page gates, in the framework's own request and cookie types. `refreshFromRequest` now also returns the parsed cookies and the updated `Cookie` header, and `toWebRequest` takes `skipBody`. `multiSession.revokeOtherSessions` also ends remembered devices that have no live session.

`@glinr/theauth-nextjs-auth` takes a `persistent` option for a theAuth backend: it carries the remember cookie through sign-in, refreshes from the middleware page gate and `createRefreshRouteHandler`, and forwards it on sign-out. Nothing changes without the option.

The Prisma adapter has `TheAuthSessionFamily` and `TheAuthSessionFamilyToken` models matching migration 0016, with typed methods for them. Copy the models, migrate and regenerate the client to use them. Downgrading: older versions ignore both tables, so they can stay; drop `theauth_session_family_tokens` before `theauth_session_families` if you remove them, which signs remembered devices out.

SQL Server: `applyMssqlSchema` creates the two tables on its next run. It never alters existing tables, and none are altered here.
