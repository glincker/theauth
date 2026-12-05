---
"@glinr/theauth": minor
"@glinr/theauth-cli": patch
---

Security fix, breaking over HTTP: more built-in handlers now authorize the signed-in user. The module functions are unchanged.

- `admin.handleRequest`: every route except stop-impersonation needs a signed-in `adminUserIds` member. Impersonation sends no `adminUserId`.
- `sso.handleRequest`: without `sso.authorizeConnectionRoutes`, the connection routes now need a signed-in `adminUserIds` member. The `sso.connection_routes_open` doctor finding is removed.
- `organization()` plugin: only an owner can grant the `owner` role, or change or remove an owner.
- Impersonation sessions are refused by the admin routes, the admin API, SSO connection management (without an authorizer) and device approval.
- The event stream refuses every connection when `requireAuth` is on and no `validateToken` is configured.
