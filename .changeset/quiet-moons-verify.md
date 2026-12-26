---
"@glinr/theauth": minor
"@glinr/theauth-email": minor
---

Before you upgrade: if your app has users who never verified their email, backfill `emailVerified` for the ones you trust, or set `keepUnverifiedCredentials` (under `passwordReset` and `emailVerification`, or on `@glinr/theauth-email`). Otherwise their first password reset or verification removes sign-in methods they added before it.

This release tightens account linking, organization routes, email proof and sign-in callbacks. Upgrade soon.

Account linking and OAuth:

- Breaking: `POST /auth/oauth/link` now takes `{ provider }` and returns `{ url }`. Send the browser there; the account the provider returns is linked in the callback. It no longer accepts `userInfo` or `tokens`, and it refuses impersonation sessions.
- `GET /auth/oauth/authorize/:provider` sets a cookie that the callback requires. Authorize and callback must share a host, and code that calls them without a browser must carry the cookie.
- `linkAccount` no longer keeps a stored refresh token when it assigns an unassigned account.
- A pending link completes only while the session that started it is still signed in. With an auth adapter, the callback needs a signed-in user.
- If you use `buildRedirectUri` to share one callback between your own OAuth calls and these routes (mixed OIDC or OAuth use), states created outside `authorize` and `link` are refused.
- If you ran the old link route, review rows in `theauth_oauth_accounts` that your users did not create.

Organization routes (`theauth.org.handleRequest` and the `organization()` plugin):

- The organization always comes from the URL path, and role, name and permission fields must have the right types.
- Changes now need the matching permission, not the `admin` role name. The plugin uses `members:invite`, `members:roles` and `members:remove`. With the default roles an admin can no longer rename the organization, change member roles or create roles. Grant `org:manage`, `members:roles` or `roles:manage` to keep that.
- Asking about another member's permissions needs `members:invite`.

Email proof:

- `@glinr/theauth-email` applies the same rules on verify and reset, and needs `@glinr/theauth` 2.2.0 or later. Verification keeps the password and second factors and ends sessions.
- A password reset on a never-verified address removes linked providers, passkeys, second factors, API keys, agents and sessions. Opt out with `passwordReset.keepUnverifiedCredentials`.
- A verification link on a never-verified address keeps the password and second factors and removes linked providers, passkeys, API keys, agents and sessions, unless the account's own session confirms it (`verify(token, { sessionUserId })`). Opt out with `emailVerification.keepUnverifiedCredentials`.
- A reset token mailed to the new address of a moved account now marks it verified.

SSO:

- The OIDC routes issue and check their own state and nonce. A `state` you pass in comes back as `relayState`, and a `nonce` query parameter is ignored.
- `GET /auth/sso/saml/:id` sets a `SameSite=None; Secure` cookie that the ACS route requires with a `RelayState`. Set `sso.samlBrowserBinding: false` if the sign-in starts on another host, or is started with `getSamlAuthUrl`.
- Sign-in starts are limited per connection and client IP (`sso.startRateLimitMax`, default 100) when `trustedProxy` provides the IP, and the OIDC `state` you pass is capped at 1024 characters. OIDC sign-ins stay valid for 600 seconds by default.
- Login limits count failed attempts only, per connection and client IP (`trustedProxy`). Without a known client IP a valid login is never refused.
- Connection routes refuse impersonation sessions, and `authorizeConnectionRoutes` receives `{ orgId }` as a second argument.
