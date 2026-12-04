# theauth

## 1.3.0

### Minor Changes

- 2883e76: Security fix, breaking over HTTP: a signed-in user can no longer put arbitrary permissions on their own API key through `apiKeys.handleRequest` or the `apiKeys()` plugin. Set `grantablePermissions` (what each user holds) or `adminOverride`; without them only an empty permission list is accepted and anything else answers 403 `permissions_not_grantable`. `theauth.apiKeys.create()` from server code is unchanged. Existing keys keep their permissions, so review keys users created over HTTP.
- b4056f6: Security fixes:

  - The `organization()` plugin no longer lets an admin hand out, change or remove a role holding permissions the admin lacks. Revoking an invitation over HTTP needs the same rank.
  - Breaking over HTTP: accepting an organization invitation needs a verified address. `allowUnverifiedInvitationAccept: true` restores the old behaviour.
  - An email verification token only verifies the account while its address is still the account's own.
  - The mailbox claim leaves accounts the email package already verified untouched, also removes pending mobile sign-in codes and OAuth authorization codes, and sweeps twice so credentials written while it runs do not survive.

- 7afa926: Security fix, breaking over HTTP: the built-in management handlers now authorize the signed-in user. Without a session (Bearer token or session cookie) they answer 401. Ids in the request that name the caller are ignored. The module functions are unchanged.

  - `admin.handleRequest`: every route except stop-impersonation needs a session of an `adminUserIds` member. Impersonation sends no `adminUserId`.
  - `apiKeys.handleRequest`: keys are created, listed, rotated and revoked for the session user only.
  - `org.handleRequest`: the session user is the owner on create, the inviter on invite and the member on accept (the invitation email must match). Other routes need membership or the matching role permission. Only an owner can grant or change the `owner` role, and nobody can grant more than they hold.
  - `sso.handleRequest`: the `/auth/sso/connections` routes need an `adminUserIds` member, or approval from the new `sso.authorizeManagement` option.
  - `organization()` plugin: only an owner can grant the `owner` role, or change or remove an owner.
  - Impersonation sessions are refused by the admin routes, SSO connection management and device approval.
  - The event stream refuses every connection when `requireAuth` is on and no `validateToken` is configured.

  `createOrgModule` and `createApiKeyManagerModule` take a session manager as a third argument, `createSsoModule` takes `{ sessionManager, isAdmin }`. `createTheAuth` supplies them when `auth.session` is configured.

- eaae8ed: - Breaking over HTTP: `POST /auth/org/:orgId/members` no longer adds any existing user. It answers 403 unless the new `org.authorizeMemberAttach` hook returns `true`. Use invitations, or call `addMember` from your own server code, which is unchanged.
- a4bfb66: Changing a password now ends all of the user's sessions, including the one that made the change. This covers username change-password and the forced change through the sign-in gate.

  - A caller who presented a session gets a replacement in `result.session`, and the HTTP handler sets its cookie. It expires no later than the session it replaces. The HTTP body includes `session.token` only for `Authorization: Bearer` requests, and those clients must switch to it. Cookie callers get the token in the cookie only.
  - Direct callers of `changePassword` must pass `{ request }` and use `result.session`. Without a session on the request `session` is `null`, and the HTTP handler clears the cookie.
  - Sessions are revoked before and after the new password is stored. If revocation fails, the call throws.
  - Set `username.revokeSessionsOnPasswordChange` to `false` to keep existing sessions.
  - `session.create` accepts a `notAfter` option that caps the new session's expiry.

  When `baseUrl` is unset, the `Secure` attribute on cookies from the username, sign-in gate, passkey and OAuth handlers is now decided from the request and `trustedProxy`. It is left off only for plain http on a loopback host, so plain http on a non loopback host without `baseUrl` now gets `Secure` cookies, which browsers will not store. Serve over https, or set an explicit `http://` `baseUrl` to keep cookies without `Secure`.

- 4fc6413: Security fix: authenticator and backup code guesses are now limited per user (default 5 per 300 seconds, `attemptLimit` to change it) on the headless TOTP routes, the `twoFactor()` plugin and the sign-in gate challenge. Over the limit the routes answer 429 `TOTP_RATE_LIMITED` with `Retry-After`. A correct code clears the count. Counts use the `rateLimit` secondary storage; configure a shared one when running several instances.

### Patch Changes

- 53bc9e3: - `clearUnverifiedCredentials` now also deletes the account's stored OAuth access and refresh token rows and its token vault connections and consents. Signed access tokens already issued stay valid until they expire.
- a1cd622: Security fix: `databaseStorage().incr` now counts every call when several callers open a new window at the same time. Rate limits, lockouts and single-use replay checks backed by the database store could otherwise let more than one caller through.
- 6c32fcf: - Device authorization: wrong user codes are counted before the lookup, so parallel guesses cannot pass the limit. A fast poll no longer rewrites the grant, and only one of an approval and a denial wins.
  - Behaviour change: when the code request named a `client_id`, `POST /auth/device/token` now needs the same `client_id` and answers `invalid_grant` otherwise.
- 5f0da37: Security fix: impersonation sessions lasted for the normal session `maxAge` and not for `impersonationTtlSeconds` (default one hour). `admin.impersonate` now creates them with that deadline, capped by `maxAge`, and returns the real `expiresAt`. Impersonation sessions issued before the upgrade are rejected once their recorded deadline has passed.
- 8495639: Security fix, breaking over HTTP: on `theauth.passkey.handleRequest` the routes `POST /auth/passkey/register/options`, `POST /auth/passkey/register/verify`, `GET /auth/passkey/credentials` and `DELETE /auth/passkey/credentials/:id` now require a session (Bearer token or session cookie) and act on its user. A `userId` in the body or query is ignored, and without a session the answer is 401. `userName` is still read from the body. `createPasskeyModule` takes an optional third argument, the session manager, which `createTheAuth` supplies when `auth.session` is configured. The login routes and the module functions are unchanged.
- 34a7a02: Security fix: the `additionalFields()` routes `GET /auth/users/fields` and `PUT /auth/users/fields` read and wrote the fields of any `userId` in the query or body. They now serve only the signed-in user and answer 403 for another user id. Sending your own id still works.
- 82f2e38: Fix audit chain rows that contain a NUL character (U+0000), for example in a resource name, a reason or a parameter. Postgres refuses NUL in text and JSONB, and some SQLite builds cut a string at the first one, so the row read back no longer matched the hash computed before the insert and the chain failed verification for good. Audit text is now scrubbed before it is hashed: each NUL becomes U+FFFD, so the hashed text is what every backend stores.
- 67f0ad8: Fix the delegation subset check so an agent holding an exact resource such as `tool:db` can no longer delegate a deeper resource such as `tool:db:secrets`. The subset check now agrees with the runtime matcher. Use a wildcard grant (`tool:db:*`) when an agent should be able to delegate everything below a resource.
- bf8a3d8: Security fix: `theauth.emailVerification.handleRequest` served `POST /auth/verify-email/send` for the `userId` and `email` in the request body, so anyone could trigger verification mail for any user id or point the token at an address they control. The route now needs a session, acts on the session user (a body `userId` is ignored) and refuses an email that is not the one on that account. `createEmailVerificationModule` takes an optional fourth argument, the session manager, which `createTheAuth` supplies when `auth.session` is configured; without one the route answers 401. `POST /auth/verify-email/confirm` is unchanged.
- 7575768: Magic link and email OTP now mark the address verified when the link or code is redeemed. Before, an existing account that was created unverified stayed unverified after its owner proved the mailbox, so a squatter who registered the address first kept whatever credentials they had planted.

  New option `clearUnverifiedCredentials` on `magicLink` and `emailOtp` (default `false`). When it is on and the account was unverified until the proof, the passwords, linked providers, passkeys and sessions on it are deleted first, which closes account pre-hijacking. It is off by default in this patch because deleting credentials would surprise 1.x apps whose users sign up unverified and use a password; turn it on if any of your sign-up paths creates credentials before the address is verified. Version 2 clears them by default.

- eac87b1: Revoke the user's refresh tokens for the same client when an already rotated OIDC provider refresh token is presented again (RFC 9700 section 4.14.2). Before, the replayed token was refused but a newer token from the same chain stayed valid. Because 1.x has no family id column, the family is every refresh token of that user and client, so a replay also signs that user out of the client's other devices.
- 7f05eff: Security fix: Google One Tap signed in to any existing local account with the same email, ignoring Google's `email_verified` claim and the local verification state, and compared the address without lowercasing. Anyone who registered a victim's address first (through a path that does not verify it) could keep access after the victim later signed in with Google. One Tap now links only when Google says `email_verified` and the local address is verified, matches the address case-insensitively, and otherwise answers 409 `ACCOUNT_EXISTS`. New users are stored as verified only when Google says so.

  This changes behavior for 1.x apps whose existing users have unverified emails: they now get 409 on One Tap until they sign in with their existing method and verify the address. The old behavior is the vulnerability, so the safe path is the default. To keep it anyway, set `unsafeAllowUnverifiedEmailLinking: true` on `oneTap()`.

- 808e685: Security fix: the `passkey()` plugin routes `POST /auth/passkey/register/options` and `POST /auth/passkey/register/verify` preferred a `userId` from the request body over the signed-in user, so any signed-in user could register a passkey on another account. They now register only on the session user and answer 403 when the body names someone else. Sending your own id still works.
- b76af94: Fix the hourly call budget (`maxCallsPerHour`, table `theauth_rate_limits`). It read the counters and then wrote one back, so parallel calls could all see room and pass the limit. The count is now reserved first with one guarded increment (or an insert on a deterministic bucket id), then summed, and a call over the limit hands its slot back. A call may be refused when it would just have fit, but the budget is never exceeded.
- edf0763: Security fix for SAML sign-in (`sso.saml`): the signature check skipped the digest comparison whenever the signed `Reference` pointed at nothing in the document or lacked digest elements, and it did not tie the signature to the assertion the login is read from. A signature that was valid over unrelated content, or a signed assertion placed next to an attacker's unsigned one (signature wrapping), could authenticate a user chosen by the attacker. The check now fails closed: exactly one `Reference` with a digest, a unique referenced element, a signature that sits inside the element it covers, exactly one assertion in the document, and a signature that covers that assertion (directly or through the Response).

  This patch is a targeted fix. It does not add exclusive canonicalization, X.509 certificate parsing (the `cert` option still has to be a PEM public key), issuer pinning, `InResponseTo` enforcement or a replay cache, and `wantAuthnResponseSigned: false` still disables the check. Those arrive with the rewritten verifier in version 2. If you rely on SAML, do not set `wantAuthnResponseSigned: false`, or terminate SAML in a dedicated SAML library or identity broker until you can upgrade.

- 52c5748: Fix four single use values that could be spent twice by concurrent requests: the OIDC provider authorization code, the OIDC provider refresh token, the JWT session refresh token and the passkey challenge. Each claim is now one conditional update or delete whose changed row count decides the winner, so the losing request gets `CODE_ALREADY_USED`, `REFRESH_TOKEN_REVOKED`, `REFRESH_TOKEN_USED` or `CHALLENGE_NOT_FOUND`.
- 650c660: Security fix: the headless `theauth.totp.handleRequest` routes (`/auth/2fa/setup`, `enable`, `verify`, `disable` and `backup-codes`) acted on the `userId` in the request body, so a caller could start two-factor setup for another user and try codes against another user's second factor. They now act on the user of the validated session (Bearer token or cookie) and answer 401 without one. A body `userId` is ignored. `createTotpModule` takes an optional third argument, the session manager, which `createTheAuth` supplies when `auth.session` is configured; without one the routes answer 401.
- ad6f826: Security fix: `theauth.username.handleRequest` served `POST /auth/username/change-username` and `POST /auth/username/change-password` for the `userId` sent in the request body and never checked a session, so anyone who knew a user id could rename that account or probe its password. Both routes now act only on the user of the validated session (Bearer token or session cookie) and answer 401 without one. A `userId` in the body is ignored. Clients that called these routes without a session must now send the session token. `SessionManager` also exposes its `cookieName`.
- 289d1e3: - Phone sign-in: the per code attempt cap is now a single conditional write, a code signs in once, and a number gets 10 wrong guesses per hour across resent codes (`phone.attemptLimit`, `phone.attemptStorage`).
- a98e0d7: - A SCIM replace or patch that moves a user to a different email address now resets `emailVerified`. A change of letter case keeps it.
- e9d5606: - After SCIM changes the address of a proven account, invitation acceptance waits until the new address is proven, and that proof keeps the account's credentials.
  - Password reset and verification links mailed to the previous address stop working, from core and from the email package.
- b2278b0: Security hardening of sessions and credentials:

  - `clearUnverifiedCredentials` now also removes the email package password, TOTP records, API keys, OIDC provider codes and refresh tokens, JWT and rotating refresh tokens and trusted devices, and revokes the account's agents. Access tokens already issued by the OIDC or MCP servers still run out on their own.
  - Revocation fan-out (`onRevoke`) now sees the sessions ended by a mailbox claim and by an email package password reset.
  - The replacement session after a password change keeps the old session's metadata, such as `sid`. Core change password no longer sets a cookie for `Authorization: Bearer` callers, who read the token from the body.
  - A custom `session.cookieName` is now used by plugin authentication, `/auth/session`, `/auth/sign-out`, adapter guards, OIDC logout and the passkey and OAuth plugin cookies.
  - A forced password change rewrites every password store that has an account, and stays forced when one of them refuses the new password.

- e9d5606: - Core and the email package now read each other's record of a repeated sign-up. Settling it in the email package also clears the account's core credentials, so upgrade both packages together.
  - `createEmailAuth` refuses Postgres, MySQL and D1 databases with a clear error. It needs a synchronous SQLite driver.
- c94a7f5: Security fix, breaking over HTTP: starting TOTP enrolment on an account that already has two-factor authentication enabled (`POST /auth/2fa/setup` on `theauth.totp.handleRequest`, and `POST /auth/2fa/enroll` on the `twoFactor()` plugin) now needs a current TOTP code or an unused backup code as `code` in the body, and answers 403 `TOTP_ALREADY_ENABLED` without one. Restarting an enrolment that was never activated needs no code. The `totp.setup(userId)` function is unchanged: server code that calls it must check its own caller.

## 1.2.0

### Minor Changes

- 38156ce: Agent accountability, enforced before the action runs.

  `policy.evaluate` now returns `decision: "allow" | "deny" | "escalate"`. A typed `RiskContext` (amount, currency, data class, irreversible) and `risk.tiers` in the engine config map a request to no approval, human approval, or step-up. Pass `{ openApproval: true }` to open the approval request when a decision escalates. `effect` is still the canonical field, and `allowed` is true only for `allow`.

  Delegation now keeps constraints. `delegate()` stores the grant's constraints narrowed against the parent (`requireApproval` is OR-ed, `maxCallsPerHour` takes the smaller value, lists are intersected), and `evaluate` reads delegated permissions the same way `authorize` does. The resolved chain exposes `rootOwnerId` and `path`, and a request that names an owner different from the agent's owner is denied with `POLICY_OWNER_MISMATCH`.

  Audit rows gained `subject_id`, `actor_id`, `policy_version`, `approver_id`, `delegation_chain`, `input_provenance` and `hash_version`, and `result` accepts `"escalated"`. Set `policyVersion` in the engine config to record which policy decided. `input_provenance` is stored as given, nothing fills it in for you.

  Behavior changes to know about:

  - ABAC `requireApproval` now escalates instead of returning a plain deny. `allowed` is still false.
  - `evaluate` writes an audit row on every call, and that row joins the hash chain. A failed write is counted like any other audit failure.
  - Delegation and approval events are now chained, and retention cleanup leaves an `audit.checkpoint` row so verification still passes after old rows are deleted.
  - Chained ids are keyed pseudonyms, so GDPR erasure blanks the raw ids without breaking verification. Rows written before this release (`hash_version` null or 1) get an `audit.erasure` record and verify as erased, not as tampered.
  - `recordAuditEvent` still never throws. Failures are now counted (`getAuditWriteFailures`, `setAuditWriteErrorHandler`, `audit.onAuditError`), and the next successful write is preceded by an `audit.write_failed` row.

- 53a8661: `agent.revoke()` now revokes every active delegation chain where the agent is the source or the target, and the chains downstream of them. It returns the revoked chain ids as `revokedDelegations` and writes one `agent.cascade.revoked` audit row that joins the hash chain.
- 53a8661: Added `guardTool` and `guardTools`, which put the policy engine in front of any agent tool with an `execute` function, with no framework dependency. A denied call throws `ToolDeniedError`, a call that needs a human throws `ToolApprovalRequiredError` with the approval request id and tier, and a failed check throws `ToolGuardFailedError`. The tool never runs in those cases. Pass the `approvalId` option to retry an approved call: the guard hands it to `evaluate`, which spends it once. The `PolicyEngineConfig` type is now exported from the package root.
- 53a8661: Added signed audit checkpoints and portable receipts. `createCheckpoint` builds an RFC 6962 style Merkle tree over the chained audit rows and signs the tree head with Ed25519. `createInclusionProof`, `createConsistencyProof` and `createReceipt` produce proofs that `verifyInclusionProof`, `verifyConsistencyProof` and `verifyReceipt` check offline with only a public key. A receipt reveals the decision fields you pick and keeps the rest as salted commitments. Includes `generateCheckpointKeyPair`, `createEd25519Signer`, and a `CheckpointStore` interface with `createMemoryCheckpointStore`.
- 53a8661: `authorize()` and `policy.evaluate()` now accept an optional `approvalId`. When the matched permission requires approval, the call verifies that the approval request is approved, belongs to the same agent, matches the action and resource exactly, is not expired and was not used, then spends it with a single conditional update and allows the call. Failures are denied with `APPROVAL_NOT_FOUND`, `APPROVAL_NOT_APPROVED`, `APPROVAL_MISMATCH`, `APPROVAL_EXPIRED` or `APPROVAL_ALREADY_USED`. The audit row records `approver_id` and the approval id. A nullable `consumed_at` column is added to the approval requests table automatically.
- 53a8661: Added `resolveActorAgentId` and `allowUnmappedActors` to the MCP config. The live delegation check can now map each actor in a token's `act` chain (and the token subject) to the agent id used in delegation records before it looks up the link, so the built-in `createDbDelegationStore` works when token exchange sets `act.sub` to a user or client id. An actor the mapper returns `undefined` for rejects the token with `INVALID_TOKEN` ("unmapped actor") unless `allowUnmappedActors` is true, and a mapper that throws always rejects. Without a mapper nothing changes. `checkLiveDelegation` now takes an options object as its fourth argument in place of the `now` date.
- 53a8661: MCP: new opt-in `delegationStore` config that re-checks a token's `act` delegation chain against live link records in `validateAccessToken`. A missing, revoked or expired link rejects the token with `INVALID_TOKEN`, so revoking a parent grant no longer leaves tokens minted down the chain valid until `exp`. Adds `createDbDelegationStore(db)` and the `McpDelegationStore` and `McpDelegationLink` types. Default behaviour is unchanged when not configured.
- 53a8661: Add policy shrink: `analyzeUsage` compares an agent's effective permissions (including active delegations) with its recorded decisions, `suggestShrink` proposes a smaller set (with optional, bounded generalization), and `verifyShrink` and `previewPolicyChange` report which recorded decisions would flip for any proposed permission change. Reads audit rows in pages and never changes permissions.
- 53a8661: Added a taint-aware (information flow) tool guard. Tool arguments can carry provenance labels, given through the new `provenance` and `tracker` options of `guardTool`/`guardTools`, through `tainted()` values, or through a `ProvenanceTracker` that registers tool results as `tool_output:<tool>`. A new `policy.taint` config restricts which labels may flow into which tools with `forbid` and `require` rules, per tool or per argument, and either escalates for approval (reusing the single use `approvalId` flow) or denies with `POLICY_TAINT_VIOLATION`. The labels and the verdict are written to the hash chained decision record's `input_provenance` automatically. Behavior with no labels supplied is unchanged. New helpers: `tainted`, `untaint`, `labelsOf`, `deriveLabels`, `matchLabel`, `ProvenanceTracker`.

### Patch Changes

- 53a8661: Delegation constraints now fail closed when a child's argument patterns, IP allowlist or time window do not overlap the parent's. Before, the parent's wider value was kept and the child's restriction was silently dropped. The narrowed result now denies every call. Overnight time windows that are not identical to the other window also deny instead of falling back to the parent's.
- 38156ce: `policy.evaluate` now denies revoked, suspended and expired agents with `POLICY_AGENT_INACTIVE`. Requests that arrive with an agent token were already rejected once the agent was revoked, but `evaluate` takes an agent id directly and never read the agent's status, so a revoked agent could still be allowed by a matching permission. If you gate actions with `evaluate`, upgrade.
- 53a8661: Security fix: the policy engine now fails closed on several constraint edge cases. `maxCallsPerHour: 0` denies every call instead of meaning no limit. IPv4 allowlist parsing rejects octets such as `1abc`. `allowedArgPatterns` checks strings nested in objects and arrays, and an invalid pattern denies instead of throwing. Time windows must be `HH:MM`, support overnight ranges (start after end), and a malformed window denies. `policy.evaluate` denies an agent id with no matching row with `POLICY_AGENT_NOT_FOUND`. A throwing `afterAuthorize` or `onViolation` hook no longer causes an unhandled rejection. Delegation chain limits no longer spread large arrays into `Math.min`.
- 53a8661: Session and audit correctness fixes. Session refresh now creates the replacement before deleting the old session, and a concurrent refresh that loses the race no longer leaves two live sessions. `maxConcurrent` is re-checked after insert, so concurrent sign-ins cannot exceed the cap (a racer that loses is dropped and `create()` throws `MultiSessionLimitError`). A failing audit write no longer makes `authorize()` throw. When the delegated fallback runs, one audit row is written for the final result instead of an orphan row per path. `canonicalJson` rejects reference cycles and serializes BigInt. Rate limit windows are parsed once at construction, a zero window is rejected, and the `client_id` body scan reads at most 8 KB.

## 1.1.2

### Patch Changes

- 7383072: SCIM user deactivation (PUT or PATCH with `active=false`) and DELETE now delete the user's sessions. Previously the user was banned but kept live sessions.

## 1.1.1

### Patch Changes

- First release on the 1.x line. The public API is the one documented in [STABILITY.md](https://github.com/glincker/theauth/blob/main/STABILITY.md) and there are no API changes from the previous 0.x release. From here breaking changes only ship in a major.

## 0.8.0

### Minor Changes

- 2c6f86d: Express, Fastify and NestJS adapters now rate limit requests in three tiers and reject cross-site writes made with a cookie session. New options on every adapter: `rateLimit`, `trustedOrigins` and `csrf`. Both checks are on by default; set `rateLimit: false` or `csrf: false` to opt out.
- 3941782: Adapter rate limit counters use the `rateLimit` secondary storage, so one limit holds across instances when a shared store is configured. `guard.admit` is now async.
- 606693b: Adapter rate limits take `skip` (leave a request out) and `key` (replace the client key) callbacks.
- 292ec38: MCP authorization server: new opt-in grants and client compatibility options. `lenientClients` (optionalResource, dropUnknownScopes, loopbackAnyPort, loopbackAllowLocalhost, pathAudience) relaxes strict request checks for real-world clients and is off by default. `clientCredentials` adds the client_credentials grant for confidential clients, mapped to a principal through `resolvePrincipal`, scope-limited, with no refresh token and optional DPoP binding. `tokenExchange` adds RFC 8693 exchange of access tokens issued by this server with scope narrowing, configured-resource audience changes, a nested `act` claim capped at 3 hops, revocation checks and DPoP binding checks. `jwtBearer` redeems RFC 7523 ID-JAG assertions (`typ: oauth-id-jag+jwt`) from trusted issuers with JWKS fetched through the SSRF-safe fetcher, jti replay protection and a subject mapper. Clients can authenticate with `private_key_jwt` (registered `jwks` or `jwks_uri`, or a Client ID Metadata Document). Client ID Metadata Documents honor Cache-Control max-age within 60 seconds to 24 hours and keep a short negative cache for failed fetches. Fixes the step-up `upgrade_url`, which pointed at `/authorize` instead of `/mcp/authorize`. Metadata advertises the enabled grants and `private_key_jwt`. The client_credentials grant, previously rejected, now parses and returns `unsupported_grant_type` unless enabled.
- 292ec38: `/mcp/revoke` accepts `private_key_jwt` client authentication (`client_assertion` and `client_assertion_type`), reusing the token endpoint verifier. The assertion `aud` must be the revocation endpoint or the issuer, each `jti` is single use across the token and revocation endpoints, and an assertion cannot be combined with a client secret. `client_secret_basic`, `client_secret_post` and public clients are unchanged. Discovery now lists `private_key_jwt` and the signing algorithms under `revocation_endpoint_auth_methods_supported` and `revocation_endpoint_auth_signing_alg_values_supported`.
- bf91c2f: Native app social sign-in. The oauth plugin takes `mobile: { redirectUris }` and adds a PKCE code exchange at `POST /auth/oauth/mobile/exchange`, so a session token is never placed in a redirect URL. `@glinr/theauth-expo` gains `signInWithProvider` and `useSocialSignIn`, `createSecureStoreStorage`, and an `appState` option that refreshes the session when the app returns to the foreground. The oauth plugin now also creates the `theauth_one_time_tokens` table.
- 87e24ea: Working sign-in providers for Linear, Kick, Vercel, PayPal and Kakao: `createLinearProvider`, `createKickProvider`, `createVercelProvider`, `createPaypalProvider` (with `sandbox`) and `createKakaoProvider`. The older `linearProvider`, `kickProvider`, `vercelProvider`, `paypalProvider` and `kakaoProvider` presets read the wrong userinfo shape or the wrong endpoints and are unchanged. `genericOIDC` gains optional `scopeSeparator`, `defaultScopes`, `userinfoMethod`, `userinfoBody`, `authorizationParams`, `tokenAuth` (`"basic"`) and `pkce`, and `mapProfile` may return `emailVerified`. Existing configs behave as before.
- 292ec38: Social sign-in token API. The OAuth module gains `getAccessToken({ userId, provider })` (single flight refresh on expiry, rotated tokens persisted), `listAccounts(userId)` and `unlinkAccount(userId, provider)` with a last-credential guard, plus typed `OAuthTokenError` codes (`no_account`, `no_refresh_token`, `refresh_failed`, `revoked`, `decrypt_failed`, `last_credential`). The plugin adds `GET /auth/oauth/accounts` and `DELETE /auth/oauth/accounts/:provider` and exposes the module as `pluginContext.oauth`. Optional `tokenEncryption` seals tokens at rest with the token vault AES-256-GCM envelope; legacy plaintext rows stay readable and are re-encrypted on their next write. Built-in providers implement `refreshTokens`. Stateless sessions now share one `refreshAccessToken` call between concurrent `getAccessToken` calls.
- fdb0d52: OpenID Shared Signals Framework 1.0 with CAEP and RISC. New `sharedSignals()` plugin (also at `@glinr/theauth/signals`) mounts an SSF transmitter (stream management, status, subjects, verification, push per RFC 8935 with retry and SSRF-safe URLs, poll per RFC 8936) and a receiver that verifies Security Event Tokens (RFC 8417) and revokes local sessions on session-revoked, sessions-revoked and account-disabled. Emission is opt in through new `onPasswordChanged` (password reset), `onChange` (TOTP) and `onCredentialChange` (passkey) callbacks plus the existing session `onRevoke` and admin `onAdminAction`. Adds the `theauth_ssf_*` tables when the plugin is present.
- 292ec38: Sign-in gate covers every session-issuing path. `SignInMethod` gains `phone`, `email_otp`, `one_tap`, `siwe` and `device` (exported as `SIGN_IN_METHODS`). Phone verify, email OTP verify, Google One Tap and the device-auth plugin now call the gate before issuing a session and answer with `SignInGateError` or the standard challenge response. The `require2faFor` default is unchanged (password, social, magic_link), so the new methods only ask for a second factor when you list them; a forced password change applies to them as it does to the other methods. `createPhoneAuthModule`, `createEmailOtpModule` and `createOneTapModule` take an optional trailing `signInGate`, and `verifyCode` accepts `{ request }` for trusted-device cookies. `createDeviceAuthModule`'s `issueToken` may throw `SignInGateError` to answer the token poll with a challenge. SIWE only verifies a signature and issues no session, so it has no call site yet; the `siwe` method name is reserved for apps that mint a session from it.

  New `createPasskeyTwoFactorFactor(passkey)` makes a registered passkey usable as a second factor (`signInGate.factors`). The code sent to `/auth/sign-in/two-factor` is the WebAuthn assertion as JSON or base64url JSON, verified by the passkey module and required to belong to the challenged user.

  Stateless sessions accept `signInGate`, `gateMethod` and a per call `{ request, method }` context. `createSession` then fails with `TWO_FACTOR_REQUIRED` or `PASSWORD_RESET_REQUIRED` and the challenge in `error.details`, issuing no cookies.

- 292ec38: Central sign-in gate. Every session-issuing path (username, magic link, passkey, and the OAuth callback via `ctx.signInGate`) now asks one gate whether a session may be issued. A forced password change returns a signed challenge instead of a hard block, and users with TOTP enabled get a `two_factor_required` challenge for the methods in `signInGate.require2faFor` (default when `signInGate` is set: password, social, magic_link). New routes `POST /auth/sign-in/two-factor` and `POST /auth/sign-in/password-change` finish the flow. Optional trusted devices (`signInGate.trustedDevice.enabled`, default off) skip 2FA through a random device cookie, are listed and revoked at `/auth/trusted-devices`, and are revoked on any password change. `SignInGateError` is thrown by `username.signIn` and `magicLink.verify`, with the existing "Password reset required" message kept.

  Session limits. `auth.session.maxConcurrent` with `onLimit: "evict-oldest" | "reject"` caps concurrent sessions per user inside `sessionManager.create`. `auth.session.onRevoke` reports revoked sessions.

  OIDC logout. `createOidcProviderModule({ logout })` adds an RP-initiated `end_session_endpoint` (id*token_hint and post_logout_redirect_uri allowlist validation), advertises `end_session_endpoint` and `backchannel_logout*\*`in discovery, adds`sid`to ID tokens, and fans out back-channel logout tokens to each client's`backchannel_logout_uri`on logout and on session revoke. Failures never block local logout.`createBackChannelLogoutReceiver`can now revoke local sessions by sid or sub through a session manager or an injected`revokeSessions`callback. Adds two tables,`theauth_oidc_logout_clients`and`theauth_oidc_sessions`.

- 842e1ec: `createStatelessSessions` now refuses token cookies written before the identity binding by default (`acceptLegacyTokenCookies` was `true`). Set it to `true` for one cookie lifetime when upgrading with live sessions; otherwise affected users sign in again once.
- 20d865b: Typed plugin endpoints. `defineEndpoint` validates params, query and body with zod and exposes the shapes through `ApiOf`; `createEndpointClient` in the client package calls routes by `"METHOD /path"` key with inferred input and result types.

### Patch Changes

- d303a84: Share the rate limit and cross-site refusal writer between the Express and NestJS adapters.
- 988b17d: The remaining adapters now apply the same rate limits and cross-site write check as Express, Fastify and NestJS (`rateLimit`, `trustedOrigins`, `csrf`). The strict tier also matches when the adapter is mounted under a path prefix.
- f54c346: Trim trailing slashes with a scan instead of `replace(/\/+$/, "")`, which is quadratic on a long run of slashes (federation discovery URL, self-hosted provider presets, CLI token cache key). Match whitespace before the `>` in the codemod's closing script tag. Repeat the reserved attribute name check inline at each SCIM PATCH property write.
- 6b0eb03: Require `drizzle-orm` 0.45.2 or newer. Earlier versions do not escape SQL identifiers correctly, which allows SQL injection when an identifier is built from untrusted input (GHSA advisory for drizzle-orm below 0.45.2). The ranges in the create-theauth-app template and the examples are bumped too.
- 292ec38: Security: the stateless session token cookie is now bound to the identity cookie. A token cookie sealed under the same secret for another user, or for an older session of the same user, no longer decrypts (AES-GCM additional data over `sub` and `issuedAt`). New cookies use a `v2:` format. Legacy cookies are still read for one release: they are re-sealed in the new format on the next `getAccessToken`, and `onDeprecation` is called once per read so you can log it. Set `acceptLegacyTokenCookies: false` once old cookies have expired (after `maxAge`) to close the window; the default stays `true`.

## 0.7.2

### Patch Changes

- 43fa729: Fix the quick start snippet in the package README: enable the agent tables with `agents: { enabled: true }`, await `createTheAuth`, and create the owner row first.
- 8930a06: Record denied attempts by revoked and expired agents in the audit log. `authorize()` and `authorizeByToken()` now write a `denied` row with reason `agent_revoked` or `agent_expired` for a known agent, so the attempt is visible and stays on the agent's hash chain. Decisions are unchanged. Unknown agent ids and unknown tokens still write no row.

## 0.7.1

### Patch Changes

- 1fa2338: Resolve the client IP through the trusted proxy helper.
- 1fa2338: Scope management routes to the signed in owner when the default guard is used. With the default session resolver, `/agents`, `/delegations`, `/audit`, `/dashboard` and `POST /authorize` only act on the caller's own agents, delegations and audit rows, and `POST /agents` requires `ownerId` to be the caller. A custom `authenticate` resolver behaves as before. Core adds `guard.resolve()` and the `AdapterScope` helper so the other adapters can adopt the same checks, and `audit.export()` accepts a `userId` filter.
- 1fa2338: Upgrade notes for this release. With the default session guard, a signed in user is limited to their own agents, delegations and audit rows, so an app that used the default guard as a shared admin view must pass an `authenticate` resolver that checks admin rights. The adapters and the gateway no longer read `X-Forwarded-For` or `X-Real-IP` themselves: pass `trustedProxy: { trustedProxyCount }` or `trustedProxy: { trustedHeader }` to match your proxy, otherwise an `ipAllowlist` constraint denies because the client IP is unknown. The captcha helper no longer trusts `CF-Connecting-IP` unconditionally, use `trustedProxy: { trustedHeader: "cf-connecting-ip" }` to keep it. Adapters require `@glinr/theauth` 0.7.1 or newer.
- 1fa2338: Resolve the client IP through the trusted proxy helper. The hono and express adapters no longer read `X-Forwarded-For` or `X-Real-IP` directly. By default forwarded headers are ignored (Express still falls back to `req.ip`), so an `ipAllowlist` constraint denies when the IP is unknown. Pass `trustedProxy: { trustedProxyCount }` or `trustedProxy: { trustedHeader }` to the adapter to match your proxy setup.

## 0.7.0

### Minor Changes

- 4e37e17: Security: the framework adapters no longer serve the management routes anonymously.

  BREAKING (adapters): `/agents`, `/delegations`, `/audit`, `/dashboard` and `POST /authorize` now require an authenticated caller. Pass `authenticate: (request) => ({ id }) | null` to the adapter, or configure `auth.session` on `createTheAuth` to accept any valid session. With neither, the adapter throws when it is created. For local development only, `allowUnauthenticated: true` restores the old behavior and logs a warning. `/authorize/token`, MCP, password reset, email verification and plugin routes are unchanged.

  Other fixes:

  - hono and fastify: plugin routes now work when the adapter is mounted under a prefix (`app.route("/x", theAuthHono(...))`, `register(plugin, { prefix })`) instead of returning 404.
  - core: `plugins: [magicLink(...)]` (and the email OTP, 2FA, passkey, API key and organization plugins) now create their tables, matching the config-key form.
  - core: new `createAdapterGuard` and `isProtectedAdapterPath` exports used by every adapter.
  - create-theauth-app: templates pin `@glinr/*` packages to the versions in this release instead of stale ranges, list `sql.js` (the driver behind `provider: "sqlite"`) and `zod`, and the hono-mcp template protects its management routes with an `ADMIN_API_KEY`. The next-saas catch-all route now passes the TheAuth instance to the adapter.

- 4e37e17: Add an opt-in tamper-evident audit trail. `audit: { tamperEvident: true, hmacKey }` links each audit row to the previous one with a SHA-256 or HMAC hash, one chain per agent. New `theauth.audit.verifyAuditChain`, `replayAgent` and `exportAudit` (JSONL plus a signed manifest), a `verifyAuditExport` helper, and `theauth audit verify` / `theauth audit replay` in the CLI. `theauth_audit_logs` gains nullable `chain_seq`, `prev_hash` and `hash` columns and a unique index on `(agent_id, chain_seq)`; `createTables` adds them to existing databases and old rows are left alone. Nothing changes unless you turn it on.
- 4e37e17: Add opt-in DPoP (RFC 9449) and a `requireMcpAuth` resource wrapper for MCP.

  - New `dpop` option on the MCP config. The token endpoint verifies proofs, issues `cnf.jkt`-bound tokens with `token_type: "DPoP"`, supports server nonces (`use_dpop_nonce`) and keeps a `jti` replay cache on `SecondaryStorage`. Refresh tokens stay bound to the original key. Metadata advertises `dpop_signing_alg_values_supported`.
  - New `requireMcpAuth(ctx, handler, options)` and `mcp.requireMcpAuth(...)`: verifies Bearer or DPoP tokens, audience and scopes, returns RFC 6750, RFC 9449 and RFC 9728 challenges, and passes the handler a principal (user, agent, delegation chain).
  - Security: a DPoP-bound token is now rejected when presented as a bearer token, including through `validateToken`, `middleware`, `withMcpAuth` and `requireScopes`.
  - `McpAccessToken.tokenType` and `McpTokenResponse.token_type` widen to `"Bearer" | "DPoP"`. Persist the new `dpopJkt` field in custom token stores.
  - Hono and Express adapters forward the `DPoP-Nonce` header from the token endpoint.

- 4e37e17: Edge case hardening and opt-in session features.

  - Security: single-use credentials (magic links, email OTP attempts and codes, one-time tokens, OAuth state, SIWE nonces) are claimed atomically, so concurrent requests cannot redeem the same one twice.
  - Security: the OAuth plugin links a provider login to an existing account by email only when the provider and the local account are both verified. Otherwise it returns 409. `linkAccount` refuses to move a provider account to a different user. New accounts store `emailVerified` from the provider instead of always true.
  - Security: `withRateLimit` and the OAuth proxy use the trusted proxy rules and ignore `x-forwarded-for` and `x-real-ip` by default. Behind a proxy, set `trustedProxy`.
  - Emails are normalized in one place across all email flows.
  - Express, NestJS and Nuxt adapters send each `Set-Cookie` as its own header. Express and NestJS plugin routes honor the mount prefix. Astro, Nuxt and SvelteKit dispatchers now serve plugin endpoints.
  - New and opt-in: session cookie cache, refresh token `reuseGracePeriod`, `allowedHosts` per-request base URL, `createStatelessSessions`, OIDC back-channel and RP-initiated logout helpers, shared SIWE nonce `storage`.

- 4e37e17: Feature-gap pass, all additive.

  - Unified OTP: `createOtpService` for email and SMS with purposes (sign-in, verify-email, reset-password, two-factor), resend cooldown, attempt lockout and constant-time checks. Senders: `emailOtpSender` (wraps any email provider), `twilioOtpSender`, `consoleOtpSender`. The email OTP and phone modules gain `resendCooldownSeconds`, and email OTP now compares hashes in constant time.
  - Email adapters: `ses` (SigV4 over fetch) and `postmark`. `resend`, `sendgrid` and `smtp` are now exported from `@glinr/theauth/auth`.
  - OAuth presets: Keycloak, Authentik, ZITADEL, OneLogin, Gitea, Patreon, Box, Yandex and WordPress.com. `genericOIDC` gains `mapProfile` and `userinfoAuthScheme`.
  - CLI: `theauth doctor` (with `--json`), `theauth secret` and `theauth completions`.

- 36f15a3: Harden the MCP authorization server and token families.

  Behavior changes: `resource` is now required at the authorize and token endpoints and in `approveConsent`; `withMcpAuth` and `validateAccessToken` require `expectedAudience` (the module methods use the new `config.resource`); client secrets and stored access and refresh tokens are SHA-256 digests (legacy plaintext rows are still accepted and upgraded); refresh rotation detects reuse and revokes the token family; unknown or widened scopes on refresh return `invalid_scope`; authorization responses include `iss` (RFC 9207); `jwks_uri` is only advertised with asymmetric signing; registration no longer fetches `client_uri`; delegation reads the parent's permissions from storage, clamps the child expiry to the inbound chain, and honors inbound `maxDepth`; `TokenFamilyStore.consumeToken` claims tokens atomically.

  New, opt in: ES256/EdDSA signing with `kid`, JWKS and key rotation; jti denylist; RFC 7009 revocation (`mcp.revoke`); Client ID Metadata Documents through an SSRF-safe fetcher.

- 4e37e17: Add an opt-in migration toolkit under `@glinr/theauth/migrate`. Importers for Auth0, Keycloak, Clerk, Better Auth, Auth.js and generic CSV or JSON feed one `importUsers` call with a dry run, idempotent re-runs and conflict policies. Lazy password migration verifies PBKDF2, scrypt and (with a verifier you pass) bcrypt or argon2 hashes on first login, then rehashes. `externalIssuers` accepts tokens from an existing OIDC provider with issuer, audience and algorithm pinning and a rotating JWKS cache, with optional just in time provisioning. A sticky percentage and cohort rollout (`percent: 0` is the rollback switch), a login onboarding hook that falls back to the incumbent on any failure, a shadow mode that never enforces, and a counts-only progress report. `theauth migrate plan | import | verify | status` replaces the old placeholder message. Nothing changes unless you call it.
- 4e37e17: OTP over HTTP, all opt-in. `otpRoutes` plugin adds `POST /auth/code/send` and `/auth/code/verify` (rate limited, enumeration safe). `twoFactor({ otp })` adds email or SMS codes as a second method, and `passwordReset.otp` adds `requestResetOtp` and `resetPasswordWithOtp` plus matching routes. Fix: the Facebook preset now maps the Graph API `id` to the profile id, so sign-in no longer fails with a missing `sub` error.
- 4e37e17: Outbound token vault. New `tokenVault()` plugin and `createTokenVault()` store third-party OAuth connections per user, encrypted with AES-256-GCM (key ids for rotation), and hand agents short-lived access tokens via `vault.getAccessToken({ agentId, userId, provider, scopes })`.

  - Each read checks the agent's `vault:<provider>` `use` permission (own or delegated), the user's consent for those scopes, and the connection's scopes. Scopes can only narrow. Every read is written to the audit log.
  - Refreshes are single flight (in process and through `secondaryStorage`, new `tokenVault` feature key).
  - Connect flow endpoints under `/auth/vault/*` use PKCE S256, single-use state and bind the callback to the signed-in user.
  - `theauth.delegation.revoke()` now also revokes vault consents tied to that chain when the plugin is installed.
  - Additive: new `theauth_vault_connections` and `theauth_vault_consents` tables, created only when the plugin is present.

- 4e37e17: Add a permission simulator. `createSimulator()` answers "what would this agent be allowed to do?" with a decision (`allow`, `deny`, `needs_approval`), reasons and a step by step trace, without writing audit rows or touching rate and budget state. It supports what-if overrides (extra permissions, other delegation chains, a budget cost), `simulateMany` for agent by action matrices, and `effectivePermissions`. The opt-in `simulator()` plugin mounts the admin-only `POST /agents/:id/simulate`, and the CLI gains `theauth simulate` and `theauth permissions`. Resource matching and constraint evaluation moved into shared helpers in `policy/abac.ts` so `authorize()` and the simulator run the same code; `authorize()` behavior is unchanged.
- 20aafa0: Pluggable secondary storage, hardened device auth, CLI login, agent registration tokens.

  - New `secondaryStorage` config with memory, database, Cloudflare KV, Redis-compatible and custom adapters, plus per-feature overrides. `kvStore`, `KVStore` and `RateLimitStore` keep working.
  - Security: `rateLimit()` no longer trusts `x-forwarded-for` by default. Set `trustedProxyCount` or `trustedHeader`. Behind a proxy without either, all clients share one bucket.
  - Security: device authorization takes the approving user from the authenticated session, never from the request body. The approval endpoint rejects cross-origin and non-JSON requests.
  - Device codes are stored hashed, user code guessing is limited per user, `slow_down` persists, and a granted code can be exchanged once. The token endpoint returns an `access_token` when a session manager or `issueToken` is configured.
  - `rateLimit()` now covers `/mcp/token`, `/mcp/register` and the device endpoints, with an optional per `client_id` key. `theauth.plugins.runRequestHooks()` is new, and `plugins.handleRequest` now runs `onRequest` hooks (they were collected but never invoked).
  - CLI: `theauth login`, `logout`, `whoami` and an exported `loginWithDeviceFlow` helper.
  - New `agentRegistration()` plugin: one-time, scoped, expiring tokens that let a headless agent register itself.

## 0.6.0

### Minor Changes

- 0fa5b1e: Remove the legacy KavachOS naming. The deprecated `Kavach*` and `createKavach` exports are gone: use `TheAuth*` and `createTheAuth`. Environment variables are now `THEAUTH_*`, webhook headers `X-TheAuth-*`, cookies and the default API route use `theauth`, and database tables are `theauth_*` (existing `kavach_*` tables are renamed in place by `createTables`, no data is lost). `Auth*` aliases remain deprecated.
- 9861742: Harden the SCIM 2.0 server. List endpoints now accept the full RFC 7644 filter grammar through a real parser, with operators eq, ne, co, sw, ew, gt, ge, lt, le and pr, the and, or and not combinators, parentheses and value path selectors, plus sortBy and sortOrder. PATCH supports path expressions with value filters such as emails[type eq "work"].value, rejects changes to immutable attributes and caps a request at 1000 operations. A new opt in Me endpoint resolves the caller through a resolveSelf callback, and the Bulk endpoint returns a spec compliant 501. Every successful provisioning write can now be recorded in the audit log by passing audit with an agent id. The Enterprise User extension is supported and advertised in the Schemas endpoint, and the repo gains an Okta example and a compatibility table.

### Patch Changes

- 960fe89: Delegation requests whose permissions are not a subset of the parent's now return HTTP 400 with error code `DELEGATION_PERMISSION_SUBSET` instead of a 500. Core throws a typed `DelegationError` (codes `DELEGATION_PERMISSION_SUBSET` and `DELEGATION_DEPTH_EXCEEDED`) and every REST adapter maps it to a 400 using that code.
- dfd31f9: Fix `ipAllowlist` denying every REST call. The permission engine now resolves the client IP from the request context first (what the framework adapters pass), then `request.ip`, so the allowlist and audit log agree.
- 5e53bdb: Fix plugin endpoint rate limit windows in the anonymous, device, SIWE, and OAuth proxy plugins. They declared `rateLimit.window` in milliseconds while the plugin router reads it as seconds, so a 60_000 window lasted about 16 hours. The window is now in seconds, and the `PluginEndpoint` type documents the unit.

## 0.5.0

### Minor Changes

- TheAuth is now the canonical naming across the SDK (`TheAuthClient`,
  `TheAuthProvider`, `TheAuthError`, `createTheAuth`, and per-adapter
  equivalents like `theAuthExpress`/`theAuthHono`). This resolves a
  three-way naming collision: an earlier pass renamed `Kavach*` to `Auth*`,
  this pass supersedes that with `TheAuth*` as canonical.

  Non-breaking. Both `Auth*` and `Kavach*` names remain as deprecated
  aliases pointing at the same implementation and will keep working until
  a future major version. No behavior changed, only naming.

  Also fixes two adapters (`express`, `hono`) that were missed by the
  earlier `Auth*` rename entirely and still only exported `kavach`-prefixed
  names.

## 0.4.2

### Patch Changes

- fix: re-export the 10 new OAuth provider factories from `@glinr/theauth/auth`

  The wave that added Notion, Spotify, Discord, Slack, Twitch, Reddit, Figma, Dropbox, Zoom, and Atlassian updated the OAuth `providers/index.ts` barrel but left the top-level `auth/index.ts` pointing at the old 9-provider list. Consumers could not import the new factories or their `DEFAULT_*_SCOPES` constants from `@glinr/theauth/auth`. Replaced the explicit list with `export *` so new providers picked up automatically in future releases too.

## 0.4.1

### Patch Changes

- fix: expose the `@glinr/theauth/standards` subpath

  The standards module shipped in 0.4.0 but was missing from `tsup.config.ts` entries and the `exports` field in `package.json`. Consumers can now `import { AGENTIC_JWT_CLAIMS } from "@glinr/theauth/standards"` as the docs describe.

## 0.4.0

### Minor Changes

- feat: v3 wave

  - Agentic JWT claim constants (`AGENTIC_JWT_CLAIMS`) from `draft-goswami-agentic-jwt-00` and `draft-liu-agent-operation-authorization-01`, behind a new `emitAgenticJwtClaims` config flag. Populates `agent_id`, `agent_type`, and `trust_tier` on issued tokens when on. Off by default.
  - Ten OAuth providers (Notion, Spotify, Discord, Slack, Twitch, Reddit, Figma, Dropbox, Zoom, Atlassian) promoted to first-class named exports with typed factories, `DEFAULT_X_SCOPES` constants, and profile normalisers.
  - `exportAuditAsVC` in `@glinr/theauth/vc` for compliance audit exports as W3C Verifiable Credentials (`ldp_vc` or `jwt_vc`, individual or Verifiable Presentation).
  - Initial `@glinr/create-theauth-app` scaffolder on npm with a Next.js App Router template.

## 0.3.0

### Minor Changes

- feat: add cookieAuth adapter and external auth mode

  - `cookieAuth()` adapter: validates JWT from httpOnly cookies (for Go/Python/etc backends)
  - `KavachProvider` external mode: delegate auth to any external API
  - Feature-gated table creation: only creates tables for features you enable

## 0.1.0

### Minor Changes

- 94804ec: Launch release: promote core and primary client-facing packages to the 0.1 line.

  Highlights:

  - Stabilize package exports and build artifacts for launch.
  - Ship improved CLI version handling and launch docs.
  - Keep adapters/plugins/dashboard on existing release tracks for a separate coordinated versioning pass.
