# @glinr/theauth-extension

## 0.1.1

### Patch Changes

- ca021a0: Tighter rules for account erasure, provisioning and clients. Check these before upgrading.

  - GDPR delete: `keepAuditLogs` is now set with `gdpr({ keepAuditLogs })` (default `true`) and ignored in the request body. `deleteOrganizations` removes only organizations where the user is the sole owner.
  - Organizations: `ownerId` moves to another owner when the current one is removed or demoted. Groups created over SCIM have no owner member: `ownerId` holds a placeholder (`u_scim_group_owner`) that the SCIM user endpoints hide. Groups created earlier keep their stored owner until a member change removes them with no `owner` member left; then the placeholder takes over.
  - SCIM users: emails are stored lowercase, duplicates are matched without case, and `active` changes and DELETE apply to every account on the same address. `active: true` lifts only bans that SCIM set. Deactivating a user with a temporary ban suspends its expiry until reactivation.
  - SCIM PATCH: attribute names are case insensitive and may carry the core schema URN. Group PATCH applies `replace` on members and answers 400 to operations it does not support.
  - SCIM groups: unknown member ids answer 400, and a change that removes the last owner answers 409.
  - SPIFFE: a caller limited to its own resources must send a JWT-SVID `presentation`, or the certificate of its own TLS connection, to link an id.
  - Polar checkout uses the account email and ignores `customerEmail` in the request.
  - Trusted devices: set the cookie from `createDeviceCookie()` before calling `generateFingerprint`. Devices trusted earlier have to be trusted again.
  - Shared signals: a stream's `aud` must be the receiver `id` or one of the `audiences` returned by `authenticate`. Existing streams keep their stored `aud`.
  - Stripe: `client_reference_id` no longer links an unknown customer to a user unless you set `allowClientReferenceId: true`, and it is always ignored on Payment Link sessions. Checkouts made by `createCheckoutSession` already carry the user's customer id and are not affected. A checkout for a user who already has a different Stripe customer is ignored, which includes pricing table purchases made with a new customer.
  - Electron: storage IPC accepts only the top frame of a local, app-scheme or localhost page. List remote origins in `setupTheAuthIpc(storage, { allowedOrigins })`.
  - Extension: `signOut` waits for a token refresh in progress.

## 0.1.0

### Minor Changes

- 87e24ea: Add `@glinr/theauth-extension`: OAuth 2.1 authorization code with PKCE (S256), state and nonce for Manifest V3 browser extensions through `identity.launchWebAuthFlow`. Includes RFC 8414 discovery, RFC 8707 resource indicators, single flight token refresh that survives service worker restarts, optional AES-GCM sealing of the refresh token with a non-extractable key, optional DPoP through `@glinr/theauth-client`, and `exposeAuthToBackground` / `createAuthClient` so popups and content scripts get access tokens without ever receiving the refresh token.
