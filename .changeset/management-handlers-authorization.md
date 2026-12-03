---
"@glinr/theauth": minor
---

Security fix, breaking over HTTP: the built-in management handlers now authorize the signed-in user. Without a session (Bearer token or session cookie) they answer 401. Ids in the request that name the caller are ignored. The module functions are unchanged.

- `admin.handleRequest`: every route except stop-impersonation needs a session of an `adminUserIds` member. Impersonation sends no `adminUserId`.
- `apiKeys.handleRequest`: keys are created, listed, rotated and revoked for the session user only.
- `org.handleRequest`: the session user is the owner on create, the inviter on invite and the member on accept (the invitation email must match). Other routes need membership or the matching role permission. Only an owner can grant or change the `owner` role, and nobody can grant more than they hold.
- `sso.handleRequest`: the `/auth/sso/connections` routes need an `adminUserIds` member, or approval from the new `sso.authorizeManagement` option.
- `organization()` plugin: only an owner can grant the `owner` role, or change or remove an owner.
- Impersonation sessions are refused by the admin routes, SSO connection management and device approval.
- The event stream refuses every connection when `requireAuth` is on and no `validateToken` is configured.

`createOrgModule` and `createApiKeyManagerModule` take a session manager as a third argument, `createSsoModule` takes `{ sessionManager, isAdmin }`. `createTheAuth` supplies them when `auth.session` is configured.
