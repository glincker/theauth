# @glinr/theauth-cli

## 1.4.3

### Patch Changes

- Updated dependencies [09c437c]
  - @glinr/theauth@3.0.1
  - @glinr/theauth-hono@6.1.1

## 1.4.2

### Patch Changes

- ca021a0: Stricter authorization defaults. Several of these change what an existing setup accepts, so read the ones you use. Each item names the option that restores the earlier behavior where there is one.

  - HTTP management routes: a signed-in user can keep or narrow the permissions of their own agents, devices and enrollment tokens, but not add to them. Say what users may grant with `grantablePermissions` (a list, a function or `"any"`). A custom `authenticate` is not affected. The `agentRegistration` plugin has the same option for users who are not admins.
  - MCP authorization: without a `consentPage`, only `preRegisteredClients` get an authorization code. Other clients get `CONSENT_REQUIRED` unless `skipConsent` allows them.
  - MCP token exchange keeps the audience of the subject token. Set `tokenExchange.allowAudienceChange` to let an exchange target another configured resource.
  - The MCP refresh and jwt-bearer grants check that the user owns the agent the client is bound to, as the authorization code grant already did.
  - MCP client registration accepts only `http` and `https` redirect URIs for loopback hosts.
  - A2A servers with `authenticate` serve a task only to the caller that created it. Tasks stored before this release have no recorded owner and are refused. Use `authorizeTask` to share tasks or admit older ones.
  - Federation tokens must carry the federation token type and name the receiving instance. Pass `targetInstance` when issuing, or set `allowMissingAudience` on the receiver.
  - `did:web` documents are fetched from public https hosts on the default port only, without following redirects, and must name the requested DID. On Workers, set `did.fetch.resolver`.
  - SCIM answers 401 to every request while `bearerToken` is empty or unset.
  - Admin API: `requiredApprovals` in the request body can raise the configured number of approvers, not lower it.
  - Gateway policies cover other spellings of a path (letter case, percent-encoding, repeated slashes, dot segments). Set `caseSensitivePaths` for a case sensitive upstream.
  - The gateway answers 400 to a path holding an encoded slash or backslash (`%2F`, `%5C`). Set `allowEncodedSlashes` if your upstream needs them.
  - Gateway `HEAD` requests match `GET` policies, and a protected `/admin/` policy also covers `/admin`.
  - A gateway behind TLS needs `agents.confirmation.dpop.resourceUrl` to verify DPoP proofs.
  - Creating an agent over HTTP with permissions answers 403 until `grantablePermissions` is set.
  - `@glinr/theauth-gateway` needs `@glinr/theauth` 3.0.0 or later.
  - Every stored MCP client with another redirect scheme is refused at authorization, unless it is a client ID metadata document or listed in `preRegisteredClients`.
  - A2A handlers receive `{ agentId, taskStore }` as an added argument. Write tasks with `context.taskStore`: with `authenticate` set, a new task that a handler writes to its own store object or to `server.taskStore` has no owner and is refused.
  - `discoverInstance` fetches only public https hosts, so `http://localhost` no longer works.
  - Gateway policies that list permissions always need a token, also with `requireAuth: false` or `public: true`.
  - The gateway asks for proof of possession when an agent token is bound to a key or certificate, and accepts the `DPoP` scheme.

- ca021a0: Safer defaults for device approval, the OIDC provider, SIWE, SSO, phone sign-in and credentials. Upgrade soon.

  Before you upgrade:

  - **If you imported Supabase users with an earlier release and use phone sign-in:** run `theauth migrate import` again, with `phone_confirmed_at` in the export and `--apply`, before phone sign-in serves this version. The second run changes only phone keys. Until then those numbers do not sign in to their accounts, and a sign-in creates a new one.
  - Read the dry run first (the same command without `--apply`). It prints a count per reason, such as `PHONE_KEYS` and `PHONE_IN_USE`, and `--json` lists each record. On a second run the `create` count is the number of export rows that matched no account: they are new to this database, or would become duplicates. Check them before you apply.
  - If a number already signed in, a new account holds it and the run reports `PHONE_IN_USE` without changing either. That account has a random `@phone.local` address and no external id: move any data you need from it, delete it, and run the import again.
  - A run never replaces a `verifiedPhone` an account already has, and a new imported user does not get a number another account holds.
  - Device approval pages must call `POST /auth/device/lookup` and show the client and scope before Approve, and hosts should set `validateClient`. Neither happens by itself.
  - `siwe()` and `createSiweModule()` throw without `verifySignature`, also in browser code that only builds messages. `unsafeSkipSignatureVerification: true` is for local development.
  - OIDC `authorize` needs `consentGranted: true`, a client in `trustedClientIds`, or `requireConsent: false`. It returns `CONSENT_REQUIRED` otherwise.
  - OIDC redirect URIs must be `https` or loopback `http`, with no fragment, at registration and at `authorize`, including stored clients. `allowedRedirectSchemes` adds others, such as a native app scheme or `http`.
  - OIDC discovery omits `registration_endpoint` unless `advertiseRegistration: true`.
  - SSO logins fail for an address outside the connection domain, subdomains and non-email SAML NameIDs included. `allowAnyEmailDomain: true` turns the check off. The result has `user.emailVerified`.
  - The `deviceAuth()` session token response no longer carries `scope`. A custom `issueToken` still echoes it, or returns its own `scope` (`null` for none).
  - Phone numbers from an earlier Supabase import no longer sign in by themselves, including on accounts the import adopted by email. `trustImportedPhones: true` restores them if every imported number was confirmed.
  - The Supabase import needs `phone_confirmed_at`. Without it the number is kept as `unconfirmedPhone`. Numbers get the `+` that Supabase leaves out.
  - New phone accounts get a random `@phone.local` address, not one built from the number.
  - Guest upgrade trims and lowercases the address and answers 400 for an invalid one. Guest upgrade and email sign-up refuse `@phone.local`, `@username.local` and `@theauth.anonymous`.
  - Impersonation sessions get 403 when they create or rotate API keys, register passkeys, set up TOTP, create an agent or rotate its token, register a device, create an enrollment token, add a device credential, link a SPIFFE ID, change an agent or device, create a delegation, mint an agent registration token, connect a vault provider or grant vault consent, authorize an MCP client or change the username. The same applies to creating an organization, inviting, adding or changing a member or role, accepting an invitation, upgrading a guest account, resuming a device and issuing a device bundle. A host that calls `mcp.approveConsent` itself must refuse impersonation there.
  - An `expiresAt` that is not a date is refused with 400, and `apiKeys.create` throws.
  - Rate limits count an IPv6 /64 as one client, and IPv4-mapped addresses as IPv4. Set `ipv6Subnet: 128` in the proxy or `rateLimit` settings to count each address. `withRateLimit` takes `ipv6Subnet` too. Password lockout by IP and SPIFFE limits always use /64.

  Also new: `POST /auth/device/lookup` (and `lookup()` on the device module) returns the client and scope behind a user code, `validateClient` refuses unknown device clients, `rateLimitIpKey` is exported, and a `MigrationStore` may implement `updatePhoneKeys` and `isPhoneTaken` (a custom store without them is not updated by a second run and does not check for numbers in use).

  TypeScript: `registration_endpoint` is optional on `OidcDiscoveryDocument`, and custom `DeviceAuthModule` implementations need `lookup`, and custom `SsoModule` implementations and mocks must return `user.emailVerified`.

- Updated dependencies [ca021a0]
- Updated dependencies [ca021a0]
- Updated dependencies [ca021a0]
- Updated dependencies [ca021a0]
- Updated dependencies [ca021a0]
- Updated dependencies [ca021a0]
- Updated dependencies [ca021a0]
- Updated dependencies [ca021a0]
- Updated dependencies [ca021a0]
- Updated dependencies [ca021a0]
  - @glinr/theauth@3.0.0
  - @glinr/theauth-hono@6.1.1

## 1.4.1

### Patch Changes

- Updated dependencies [e5f8165]
  - @glinr/theauth@2.1.1
  - @glinr/theauth-hono@6.1.0

## 1.4.0

### Minor Changes

- 3b1bf09: `theauth doctor` and `theauth doctor --security` check persistent session lifetimes. `persistent.lifetime_long` fires when `idleTimeoutMs` is over 30 days or `absoluteLifetimeMs` over 90 days. `persistent.idle_missing` fires when `idleTimeoutMs` is not shorter than `absoluteLifetimeMs`. The security linter reports them as `sec.persistent.lifetime_long` and `sec.persistent.idle_missing`. Move the two ceilings with `THEAUTH_DOCTOR_PERSISTENT_MAX_IDLE_MS` and `THEAUTH_DOCTOR_PERSISTENT_MAX_ABSOLUTE_MS`.

### Patch Changes

- 0bc0cf5: - `loginWithDeviceFlow` sends `client_id` with every token poll.
- 0bc0cf5: - `theauth doctor --security` reports `sec.api_keys.no_scope_resolver` even when the `org` module is set, because organization roles no longer grant API key permissions.
- 0bc0cf5: Security fix, breaking over HTTP: more built-in handlers now authorize the signed-in user. The module functions are unchanged.

  - `admin.handleRequest`: every route except stop-impersonation needs a signed-in `adminUserIds` member. Impersonation sends no `adminUserId`.
  - `sso.handleRequest`: without `sso.authorizeConnectionRoutes`, the connection routes now need a signed-in `adminUserIds` member. The `sso.connection_routes_open` doctor finding is removed.
  - `organization()` plugin: only an owner can grant the `owner` role, or change or remove an owner.
  - Impersonation sessions are refused by the admin routes, the admin API, SSO connection management (without an authorizer) and device approval.
  - The event stream refuses every connection when `requireAuth` is on and no `validateToken` is configured.

- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [d1f20cc]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [f07a6da]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [f07a6da]
- Updated dependencies [0bc0cf5]
- Updated dependencies [3b1bf09]
- Updated dependencies [3b1bf09]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
- Updated dependencies [3b1bf09]
- Updated dependencies [0bc0cf5]
- Updated dependencies [0bc0cf5]
  - @glinr/theauth@2.1.0
  - @glinr/theauth-hono@6.1.0

## 1.3.0

### Minor Changes

- 746da30: Quorum approvals follow-ups. The Prisma adapter gains `requiredApprovals` on `TheAuthApprovalRequest`, a `TheAuthApprovalVote` model and `castApprovalVote` / `listApprovalVotes`, with the same single vote guarantee as core (composite primary key plus one conditional `updateMany`). A new `theauth approvals` command (list, show, approve, deny, request with `--required-approvals`) drives the admin API. The Python and Go clients send `requiredApprovals` and read `requiredApprovals`, `approvalsReceived` and `approvers`. Fixed: when concurrent votes pushed the count past the quorum, the completing call reported every counted approver and recorded itself as the responder. It now reports the first `requiredApprovals` approvers.
- a561306: `/mcp/revoke` answers 503 with `Retry-After` and `temporarily_unavailable` (RFC 7009) when the revocation store cannot record a revoke, instead of a 500; the freshness cache is still dropped and unknown tokens still get 200. `mcp.cimd.block` now writes a `client` revocation row, so the blocked client's tokens are refused at once in live mode. The optional `rememberMe` choice is plumbed through username sign in, magic link verify, passkey verify, the OAuth callback (via `?rememberMe` on authorize) and the sign in gate completions; absent means no change. `theauth doctor` gains `--fail-on info|warn|fail` and the `audit.secrets_table_collision` rule.
- a561306: `theauth doctor` gains config rules that read `theauth.config.mjs` or `.js` without a database: a weak or placeholder signing secret, plain http baseUrl, WebAuthn rpId mismatch, long session lifetime, forwarded headers trusted without a proxy, missing second factor, short passwords, low PBKDF2 iterations, in-memory SAML state, offline MCP revocation without a jti denylist, unrestricted client metadata documents, missing MCP consent page, open client registration, hooks without a timeout, and audit hash-chain settings. Live mode adds `cors.wildcard` (fail) and `headers.security_off_https` (info).

  Each rule has a `severity` (`info`, `warn` or `fail`). Only `fail` exits 1, as before. `--json` adds a `severity` field to these checks and keeps the existing fields. The schema is in `docs/cli-tools.mdx`.

- a561306: `explain()` now returns `nearMisses`: when no grant matches, up to three own or delegated grants that failed on resource or action, each with a plain hint and a score (empty when `matchedGrant` is set). New `@glinr/theauth/testing` subpath with `createTestAuth`, `definePolicySuite`, `runPolicySuite`, `expectAllowed`, `expectDenied` and vitest matchers, and a new `theauth policy test <suite>` command (`--json`, `--config`, exit 1 on failure).

  Upgrade notes: `ExplainResult` gains a required `nearMisses` field. Code that builds an `ExplainResult` by hand needs `nearMisses: []`.

- a561306: Add `verifyGoAuditChain` to verify an audit chain exported by theauth-go from TypeScript. It rebuilds Go's hash input byte for byte (struct key order, HTML-escaped strings, microsecond timestamps, pseudonyms) and reports the first failure as `hash_mismatch`, `prev_hash_mismatch`, `seq_gap`, `seq_duplicate`, `unsupported_hash_version`, `pseudonym_mismatch` or `malformed_row`. It runs on Web Crypto only. The Go chain has no HMAC mode, so the verifier cannot detect a suffix rewritten by someone who can write the table, and it cannot detect truncation.

  The CLI gains `theauth audit verify-go <file.json|ndjson>`. Conformance vectors generated by the real Go code ship in the test fixtures.

- 2fab7c3: Add `verifyGoHeadCheckpoint` and `verifyGoHeadSignature` to verify the signed head checkpoint written by theauth-go (`checkpoint.CreateHeadCheckpoint`). Compared with rows exported from the Go log, it reports `chain_truncated` when a chain was cut off its tail (or is missing) and `head_mismatch` when the row at the signed position has another hash, after checking the Ed25519 signature, the domain separation and the sorted head list. Test vectors signed and judged by the real Go code ship in the test fixtures.

  `theauth audit verify-go` gains `--head <file> --head-key <file>` to run the head check next to the chain check.

- a561306: `theauth init` and `theauth doctor` rebuilt, and the project templates moved to real storage.

  `theauth init` now detects the framework and package manager from `package.json` and writes a working setup: `src/theauth.ts`, a seed script that creates the owner user with `theauth.user.create` before a demo agent (the old example created an agent for a user that did not exist and failed on the foreign key), the mount file for Hono, Express, Fastify, Next.js, SvelteKit or Nuxt, `.env.example`, and a `.env` with generated secrets (added to `.gitignore`). It stores data in a SQLite file, not `:memory:`, and prints a `curl` against the mounted routes. Re-running it never overwrites a file that exists unless you pass `--force`.

  `theauth doctor` adds `core-version` (core against the adapter peer range), `schema` (pending migrations from the ledger), `allow-unauthenticated` and `trusted-proxy`. `theauth doctor --live <url>` calls the running server: routes reachable, MCP metadata only lists mounted endpoints, and a protected route answers 401 without a token. The `--json` shape is unchanged (`{ ok, checks }`); new checks only add entries.

  Upgrade notes:

  - `theauth init` flags changed: `--framework`, `--db`, `--yes`, `--dir`, `--force`, `--mcp`. It no longer writes `theauth.config.ts` or `theauth.example.ts`. `--mcp` is accepted and skipped with a note until the database backed MCP stores exist.
  - `create-theauth-app` templates (`hono-mcp`, `next-saas`, `cloudflare-workers`) write a `.env` (or `.dev.vars`) with generated secrets, drop the hard coded dev secrets, create the owner with `user.create`, and add a `doctor` script. SQLite templates now depend on `better-sqlite3` and `provider: "sqlite-native"`, because the `sql.js` provider does not persist its file. The Cloudflare template requires `ADMIN_API_KEY` instead of `allowUnauthenticated`.
  - The `hono-mcp` template still keeps MCP clients, codes and tokens in memory. Database backed MCP stores are not available yet.

- fe7e6c6: Input provenance end to end.

  - Content hashes in `input_provenance` are now HMAC-SHA-256 under an HKDF subkey of the audit key (version tag `hv: 2`). Old plain hashes still match. `hashInputContent(content, auditKey)` takes the key now, `hashInputContentPlain` is the old function (breaking for callers that hashed themselves, see `docs/upgrading-to-2.mdx`).
  - `audit.query({ provenance: { content } })` hashes on the server and matches keyed and plain rows. `AuditEntry.inputs` exposes the recorded sources.
  - `POST /authorize` and `POST /authorize/token` accept `inputs` or a `TheAuth-Inputs` header. `GET /audit` takes `provenanceKind`, `provenanceHash` and `provenanceContent`. `sdks/openapi.json` is regenerated.
  - Gateway reads `TheAuth-Inputs`, records it on permission checks and audit entries, and strips it before the upstream. The admin MCP server reads `_meta["io.theauth/inputs"]` and `query_audit` takes provenance filters.
  - `theauth audit query` with `--provenance <kind>[:<hash>]` and `--input-content`, and an Inputs column with chips on the dashboard audit page.
  - `policy.taint.inputLabels` (off by default) turns the kinds of `context.inputs` into `input:<kind>` call labels, so a taint rule can hold a tool such as `tool:exec` for approval after a retrieved document was in context.

- fe7e6c6: IoT devices as principals (`theauth.device`, opt in with `devices` in the config). A device is backed by an agent row of type `device`, so permissions, constraints, delegation, the revocation bus and the audit chain apply unchanged.

  - Credentials: pre shared keys (`tdk_`, stored as SHA-256), public keys that sign `device-assertion+jwt` assertions (RFC 7523 layout, DPoP style `jti` replay cache), and TLS client certificate thumbprints (`x5t#S256`, RFC 8705) supplied by the host.
  - Enrollment with single use claim codes or bulk tokens with a use limit, claimed atomically, plus an attestation hook with single use nonces (RFC 9334 freshness).
  - `device.authorize` with device states (`device_suspended`, `device_revoked`, `device_expired`, `device_not_found`) and `theauthPrincipal` on every audit row.
  - Signed offline policy bundles (`device-policy+jwt`, ES256 or EdDSA, one hour default, 24 hour cap, rollback protected), with `verifyDeviceBundle` and `evaluateDeviceBundle` for the device side.
  - HTTP routes under `/devices` (owner scoped) and `/device` (device facing), OpenAPI metadata, migration `0010-devices`, and `theauth device` in the CLI.

  Also fixed: agent registration tokens stored any `agent_type` string the caller sent; only `autonomous`, `delegated` and `service` are accepted now. The OpenAPI generator supports discriminated unions.

- 3e3855c: Add `supabase` and `workos` sources to the user importer and `theauth migrate`. Supabase reads `auth.users` rows (JSON or CSV, with optional `auth.identities`) and keeps bcrypt `encrypted_password` hashes for lazy migration. WorkOS reads List users API output and accepts an optional support-provided hash file, because the API returns no hashes. New guides: `migrate/from-supabase` and `migrate/from-workos`.
- 3953479: Opt in path aware resource matching: `resourceMatching: "path"` on `createTheAuth` (and `policy.resourceMatching` for the policy engine). Inside a colon segment `/` separates path segments, `*` matches one, `**` matches one or more, never an empty, `.` or `..` segment. The default is unchanged. Device bundles carry the mode (`rm` claim), `theauth ros2 export` takes `--resource-matching path` and `--single-level skip|widen`, `--robot` includes delegated permissions, and `--enclave-cert` sets the grant window from the certificate.

  Security fix: the delegation subset check accepted a child resource longer than an exact parent resource (parent `tool:db`, child `tool:db:secrets`), which gave the child access the parent did not have. It now uses the runtime matcher. Also, with the default matching, `devices.register` and `devices.update` refuse a `*` that is not the last segment of a device resource.

- f5616dc: Add ROS 2 and robotics authorization.

  `@glinr/theauth/robotics` is a new subpath. It maps theAuth permissions on `ros2:/topic`, `ros2:srv:/service` and `ros2:action:/action` resources (actions publish, subscribe, call, reply, execute) to the SROS2 policy format and to DDS Security 1.1 permissions and governance XML, the way SROS2's own `permissions.xsl` does. `exportRos2`, `buildRosPolicy`, `diffRosPolicies` and the XML writers are pure functions. Permissions that carry constraints DDS cannot enforce (approval, step up, rate, time window, IP, argument patterns) are left out of the static grant by default and reported as gated.

  `guardRobotCommand` checks a command against `POST /authorize/token` and runs it only on an explicit allow. It fails closed on every error and lets an explicit, exact match list of safety stop resources through without a network call.

  The CLI gains `theauth ros2 export` and `theauth ros2 diff`. Exported XML is unsigned. The docs page `robotics-ros2` has the signing commands, an rclpy gate node and an rclcpp sketch.

- 701a372: `theauth ros2 export` now adds the endpoints every ROS 2 node opens at start (`/rosout`, `/parameter_events` and the node's six parameter services). Without them a node under `ROS_SECURITY_STRATEGY=Enforce` fails at creation, which was observed on ros:humble with Fast DDS. Use `--node` and `--namespace` to name the node, or `--no-node-baseline` to leave them out. In the library, pass `nodeBaseline` to `exportRos2` (off by default there).
- a561306: Versioned schema migrations with a ledger. TheAuth now records every schema change in `theauth_schema_migrations` (`id`, `name`, `checksum`, `applied_at`), runs pending migrations at startup, and exposes the state as `auth.schema.status()`. `createTables()` is a thin call to the new runner. The 1.x tables are migration `0000` (`baseline`); the audit and policy columns are `0001` to `0003`. Ids `0004` to `0006` are reserved for upcoming work.

  New `theauth db status | up | sql [--dialect sqlite|postgres|mysql] [--from <id>] [--json]` in the CLI. New exports from `@glinr/theauth`: `getSchemaStatus`, `runSchemaMigrations`, `migrationSql`, `SCHEMA_MIGRATIONS`, `SchemaOutdatedError`, `SchemaChecksumError`.

  Upgrade notes:

  - **`database.skipMigrations: true` users must apply the ledger SQL.** The schema check now runs at startup: if migrations are pending, `createTheAuth` throws `SchemaOutdatedError` listing their ids instead of failing on the first write. Generate the SQL with `theauth db sql --dialect <yours>` (on a database that already has the 1.x tables use `--from 0002`, which also creates the ledger and stamps `0000` and `0001`), run it with your own tooling, then deploy. Each migration ends with an `INSERT` into the ledger, so it reads as applied. The old hand-run files `0001_*.sql` to `0003_*.sql` are replaced by generated files under `src/db/migrations/sql/<dialect>/`.
  - Databases without the ledger are adopted, not rebuilt: tables found at the 1.x shape are stamped as applied and only the missing migrations run. Existing rows are untouched.
  - An applied migration whose SQL no longer matches its ledger checksum stops startup with `SchemaChecksumError`.
  - `decision_code` and `recorded_at_ms` stay out of the audit hash, so existing chains keep verifying.
  - `src/db/schema.ts` is now a barrel over `src/db/schema/*.ts` and the DDL moved to `src/db/ddl/*.ts`. Public imports are unchanged.
  - Postgres and MySQL now have a dialect test suite (`packages/core/tests/dialect`, opt in with `THEAUTH_TEST_PG_URL` and `THEAUTH_TEST_MYSQL_URL`). See the Database setup and storage pages for what it covers.

- a8284dc: API keys: when `apiKeys` has no `grantablePermissions` and the `org` module is on, a self service key is now capped by the creator's org roles through `org.hasPermission`. Before, every non-empty permission list was refused. Still fails closed with no org membership, no org module or a failing lookup.

  `theauth doctor --security` adds seven findings: `sec.api_keys.no_scope_resolver`, `sec.device.path_matching_off`, `sec.device.mid_wildcard`, `sec.device.bundle_ttl_long`, `sec.device.no_attestation`, `sec.approval.no_step_up` and `sec.agent.dpop_not_required`.

- 7132cde: Add `theauth doctor --security`, a linter for the security settings of a config file (`theauth.config.mjs`, `.js` or `.json`, or `--config <file>`). It reads the real `TheAuthConfig` and checks the secrets, the redirect cookie flags, the session cookie `__Host-` prefix, PBKDF2 iterations, a missing `rateLimit()` plugin, login lockout, wildcard `allowedHosts`, an empty redirect allowlist, offline MCP revocation, and org and apiKeys handlers opened with `trustedServerUse`.

  Each finding has a stable `sec.*` id, a severity (`high`, `medium`, `low`), a one line fix and a docs link. `--json` prints `{ ok, failOn, findings }`. The command exits 1 when a finding reaches `--fail-on` (default `high`) and 2 on a usage or config load error, so it can gate CI. See `docs/security-doctor.mdx`.

- 372a4ec: SPIFFE workload identity bridge. `createSpiffeBridge` verifies an X.509-SVID (one `spiffe://` URI SAN, leaf rules of the X509-SVID spec, path validation against a configured trust bundle) or a JWT-SVID (audience checked, short expiry) and maps the SPIFFE ID to an existing device or agent. An X.509-SVID also yields the RFC 8705 `x5t#S256` confirmation, and an agent can get a token bound to the certificate with `bridge.issueAgentToken`. Trust bundles can come from static roots, a bundle document, or a SPIFFE bundle endpoint refreshed on demand (https only, size and time limits, rollback guard on `spiffe_sequence`, fail closed when stale).

  Devices get a new credential kind `spiffe` (`device.addCredential(id, { kind: "spiffe", spiffeId })`, owner side only, enrollment refuses it) and `device.findBySpiffeId`. The CLI gains `theauth device spiffe verify-x509`, `verify-jwt` and `link`. The dashboard credential type lists the new kind.

- 84ebfb8: `verifyGoAuditChain` now understands the rotating pseudonyms of theauth-go (`r1:<period>:<hex>`). Before, a row written with rotation on reported `pseudonym_mismatch` whenever `pseudonymSecret` was given. A new `periodSecrets` option (object or `Map` keyed by period) checks them, a period without a secret is trusted as stored and counted in `pseudonymsUnchecked`, and `theauth audit verify-go` gains `--period-secrets <file>`.

  The approval hash is now byte for byte the one theauth-go computes for JSON shaped arguments: keys sorted by UTF-8 bytes, Go's string escaping, `-0` kept, a bigint written as digits. `NaN`, `Infinity` and other unhashable values now throw, so the call is denied instead of hashing like `null`. Shared vectors written by the real Go code, plus an end to end vector (real Go chain, rotating pseudonyms, signed head, truncation cuts) ship in the test fixtures.

- 2d1bd9a: Built in attestation verifiers for the device enrollment hook. `createAppleAppAttestVerifier` follows Apple's attestation object validation guide (CBOR object, certificate chain to the Apple App Attestation Root CA, nonce over authData and the client data hash, key id, App ID hash, counter, AAGUID) and binds the enrolled key through the client data. `createTpm2QuoteVerifier` checks a TPM 2.0 quote (restricted resident signing key, qualifying data equal to the nonce, RSASSA or ECDSA signature, PCR digest, optional certificate chain). Both use Web Crypto only and refuse on any doubt. The CLI gains `theauth device attest apple` and `theauth device attest tpm`. Tested against real fixtures: Apple's own sample plus two device recordings for App Attest, and real Google Compute Engine vTPM quotes for TPM. The IoT docs say what that does and does not cover.
- 6bdec47: Device attestation goes further. A permission can now demand a hardware attested device: `constraints.attestation` takes `minSecurityLevel` (`hardware` or `strongbox`), `bootState` and `appIds`, and is decided against facts the server derives from the verified claims stored at enrollment (`attestationFacts`). It applies in `device.authorize`, in signed offline bundles (the new `att` claim) and in delegation (a child can only narrow it), fails closed for agents, users and devices without evidence, and denies with the new code `attestation_required`. The HTTP permission schemas accept it and reject unknown fields.

  Apple App Attest: `verifyAppleAssertion` checks an assertion (signature over `authenticatorData` and the client data hash, `rpIdHash`, counter), `device.verifyAppAssertion` runs it for an enrolled device and advances `theauth_devices.app_attest_counter` with one conditional update (migration 0015), so the same assertion works once. `verifyAppleReceipt` checks Apple's fraud receipt (CMS signature, chain to Apple Root CA G3, app, key, expiry) and returns the risk metric. The verifier now returns the `attestedPublicKey` claim. Tested on real recordings from veehaitch/devicecheck-appattest and block/buzz.

  TPM 2.0: `tpm2MakeCredential` and `device.tpmActivationChallenge` (route `POST /device/tpm-activation`) run the credential activation handshake, and `createTpm2CertifyVerifier` checks TPM2_Certify of the enrolled key plus the activation. Credential blobs were accepted by TPM2_ActivateCredential on a software TPM (swtpm) for RSA and ECC endorsement keys.

  The dashboard shows verified attestation claims in the device detail panel. `theauth device attest` gains `apple-assertion` and `apple-receipt` and prints the policy facts of accepted evidence.

- 7a9dfac: Signed revocation snapshots for offline devices. With `devices.revocations` set, `issueBundle` (and `GET /device/bundle`) returns a signed list of the owner's revoked and suspended device ids next to the policy bundle. `verifyDeviceBundle({ revocations })` refuses a bundle with `revoked` when the device is listed and with `stale_revocations` when the snapshot is missing, expired or older than `maxAgeSeconds`. `verifyRevocationSnapshot` answers membership for peers. The Go package `iot/device` verifies the same format against shared vectors.

  Built in Android Key Attestation verifier for the enrollment hook: `createAndroidKeyAttestationVerifier` and `googleRevocationList`, plus `theauth device attest android` in the CLI. Tested against the real chains in google/android-key-attestation, see the IoT docs for what that does and does not cover.

  Behavior change: attestation evidence without a nonce is now refused unless `attestation.requireNonce` is false, and the hook input carries `credentialKind` and `credentialKeyThumbprint`. See the upgrade guide.

### Patch Changes

- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [be213ce]
- Updated dependencies [8bff5af]
- Updated dependencies [a561306]
- Updated dependencies [3953479]
- Updated dependencies [746da30]
- Updated dependencies [3e3855c]
- Updated dependencies [551240a]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [7adfac0]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [6fb281d]
- Updated dependencies [3e3855c]
- Updated dependencies [3e3855c]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [8bff5af]
- Updated dependencies [d62a425]
- Updated dependencies [d62a425]
- Updated dependencies [6bdec47]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [2d27ad0]
- Updated dependencies [a561306]
- Updated dependencies [746da30]
- Updated dependencies [a561306]
- Updated dependencies [2fab7c3]
- Updated dependencies [a561306]
- Updated dependencies [d6ce6fd]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [fe7e6c6]
- Updated dependencies [fe7e6c6]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [31e5ae6]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [3e3855c]
- Updated dependencies [dd6b30e]
- Updated dependencies [a561306]
- Updated dependencies [f197327]
- Updated dependencies [3953479]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [f5616dc]
- Updated dependencies [701a372]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [3e3855c]
- Updated dependencies [a561306]
- Updated dependencies [a8284dc]
- Updated dependencies [a561306]
- Updated dependencies [2d27ad0]
- Updated dependencies [a561306]
- Updated dependencies [3e3855c]
- Updated dependencies [bd34fa9]
- Updated dependencies [372a4ec]
- Updated dependencies [a561306]
- Updated dependencies [fe7e6c6]
- Updated dependencies [3953479]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a561306]
- Updated dependencies [a8284dc]
- Updated dependencies [84ebfb8]
- Updated dependencies [2d1bd9a]
- Updated dependencies [8a0aade]
- Updated dependencies [6bdec47]
- Updated dependencies [7a9dfac]
- Updated dependencies [6bdec47]
- Updated dependencies [6bdec47]
- Updated dependencies [6bdec47]
- Updated dependencies [d62a425]
- Updated dependencies [d62a425]
- Updated dependencies [d62a425]
- Updated dependencies [6bdec47]
- Updated dependencies [fe7e6c6]
  - @glinr/theauth-hono@6.0.0
  - @glinr/theauth@2.0.0

## 1.2.0

### Minor Changes

- bf41bbb: Add `theauth dev` (zero-config local first run), a Cloudflare Workers template, an opt-in `adminApi` plugin with an admin MCP server (read-only by default, writes gated by approval), a black-box agent-auth conformance suite, and LangGraph and Mastra approval wrappers.

  Breaking behavior in the gateway: the client `Authorization` and `DPoP` headers are no longer forwarded to the upstream by default. Opt out with `--forward-auth` or `stripAuthHeader: false`. The gateway also gains an MCP mode, a 10 MiB request body limit, a 30 second upstream header timeout, and hop-by-hop and `X-Forwarded-*` header handling. Core gains a browser-safe `@glinr/theauth/browser` entry.

### Patch Changes

- Updated dependencies [bf41bbb]
  - @glinr/theauth@1.3.0
  - @glinr/theauth-hono@5.1.0

## 1.1.3

### Patch Changes

- Updated dependencies [38156ce]
- Updated dependencies [53a8661]
- Updated dependencies [53a8661]
- Updated dependencies [53a8661]
- Updated dependencies [53a8661]
- Updated dependencies [53a8661]
- Updated dependencies [53a8661]
- Updated dependencies [53a8661]
- Updated dependencies [38156ce]
- Updated dependencies [53a8661]
- Updated dependencies [53a8661]
- Updated dependencies [53a8661]
- Updated dependencies [53a8661]
  - @glinr/theauth@1.2.0
  - @glinr/theauth-hono@5.1.0

## 1.1.2

### Patch Changes

- Updated dependencies [7383072]
  - @glinr/theauth@1.1.2
  - @glinr/theauth-hono@5.1.0

## 1.1.1

### Patch Changes

- First release on the 1.x line. The public API is the one documented in [STABILITY.md](https://github.com/glincker/theauth/blob/main/STABILITY.md) and there are no API changes from the previous 0.x release. From here breaking changes only ship in a major.

## 0.4.0

### Minor Changes

- 7683e4c: `theauth add <component>` copies the sign-in UI components into your project as source you own, in the shadcn style. The same items are committed under `registry/` in the shadcn registry format, so `npx shadcn add <url>` works as well.
- 4f33ad2: The dashboard no longer keeps its secret in `sessionStorage`. `POST /api/dashboard/auth` with the secret sets an HttpOnly, SameSite=Strict session cookie that lasts eight hours, `GET` reports whether it is valid and `DELETE` signs out.

### Patch Changes

- f54c346: Trim trailing slashes with a scan instead of `replace(/\/+$/, "")`, which is quadratic on a long run of slashes (federation discovery URL, self-hosted provider presets, CLI token cache key). Match whitespace before the `>` in the codemod's closing script tag. Repeat the reserved attribute name check inline at each SCIM PATCH property write.
- Updated dependencies [2c6f86d]
- Updated dependencies [3941782]
- Updated dependencies [292ec38]
- Updated dependencies [d303a84]
- Updated dependencies [606693b]
- Updated dependencies [988b17d]
- Updated dependencies [f54c346]
- Updated dependencies [6b0eb03]
- Updated dependencies [292ec38]
- Updated dependencies [292ec38]
- Updated dependencies [bf91c2f]
- Updated dependencies [87e24ea]
- Updated dependencies [292ec38]
- Updated dependencies [fdb0d52]
- Updated dependencies [292ec38]
- Updated dependencies [292ec38]
- Updated dependencies [842e1ec]
- Updated dependencies [292ec38]
- Updated dependencies [20d865b]
  - @glinr/theauth@0.8.0
  - @glinr/theauth-hono@5.1.0

## 0.3.3

### Patch Changes

- Updated dependencies [43fa729]
- Updated dependencies [8930a06]
  - @glinr/theauth@0.7.2
  - @glinr/theauth-hono@5.0.1

## 0.3.2

### Patch Changes

- Updated dependencies [1fa2338]
- Updated dependencies [1fa2338]
- Updated dependencies [1fa2338]
- Updated dependencies [1fa2338]
  - @glinr/theauth@0.7.1
  - @glinr/theauth-hono@5.0.1

## 0.3.1

### Patch Changes

- 8997cae: Package metadata: add `engines` (Node 20+) and npm provenance to `publishConfig`, refresh the CLI description and keywords, and document MCP client setup in the gateway README.

## 0.3.0

### Minor Changes

- 4e37e17: Make theAuth easy for AI coding assistants to install and use.

  - New `theauth mcp` command: a stdio MCP server with read-only `search_docs`, `get_doc`, `add_plugin`, `generate_schema` and `inspect` tools. `inspect` never returns secret values.
  - New `theauth init --agent` (with `--target`, `--dry-run`, `--force`): writes the theAuth skill and an MCP server entry for Claude Code, Cursor and VS Code, merging into existing config.
  - The CLI build now bundles the skill and a docs search index into `dist/assets`.

- 4e37e17: Add an opt-in tamper-evident audit trail. `audit: { tamperEvident: true, hmacKey }` links each audit row to the previous one with a SHA-256 or HMAC hash, one chain per agent. New `theauth.audit.verifyAuditChain`, `replayAgent` and `exportAudit` (JSONL plus a signed manifest), a `verifyAuditExport` helper, and `theauth audit verify` / `theauth audit replay` in the CLI. `theauth_audit_logs` gains nullable `chain_seq`, `prev_hash` and `hash` columns and a unique index on `(agent_id, chain_seq)`; `createTables` adds them to existing databases and old rows are left alone. Nothing changes unless you turn it on.
- 4e37e17: Feature-gap pass, all additive.

  - Unified OTP: `createOtpService` for email and SMS with purposes (sign-in, verify-email, reset-password, two-factor), resend cooldown, attempt lockout and constant-time checks. Senders: `emailOtpSender` (wraps any email provider), `twilioOtpSender`, `consoleOtpSender`. The email OTP and phone modules gain `resendCooldownSeconds`, and email OTP now compares hashes in constant time.
  - Email adapters: `ses` (SigV4 over fetch) and `postmark`. `resend`, `sendgrid` and `smtp` are now exported from `@glinr/theauth/auth`.
  - OAuth presets: Keycloak, Authentik, ZITADEL, OneLogin, Gitea, Patreon, Box, Yandex and WordPress.com. `genericOIDC` gains `mapProfile` and `userinfoAuthScheme`.
  - CLI: `theauth doctor` (with `--json`), `theauth secret` and `theauth completions`.

- 4e37e17: Add an opt-in migration toolkit under `@glinr/theauth/migrate`. Importers for Auth0, Keycloak, Clerk, Better Auth, Auth.js and generic CSV or JSON feed one `importUsers` call with a dry run, idempotent re-runs and conflict policies. Lazy password migration verifies PBKDF2, scrypt and (with a verifier you pass) bcrypt or argon2 hashes on first login, then rehashes. `externalIssuers` accepts tokens from an existing OIDC provider with issuer, audience and algorithm pinning and a rotating JWKS cache, with optional just in time provisioning. A sticky percentage and cohort rollout (`percent: 0` is the rollback switch), a login onboarding hook that falls back to the incumbent on any failure, a shadow mode that never enforces, and a counts-only progress report. `theauth migrate plan | import | verify | status` replaces the old placeholder message. Nothing changes unless you call it.
- 4e37e17: Add a permission simulator. `createSimulator()` answers "what would this agent be allowed to do?" with a decision (`allow`, `deny`, `needs_approval`), reasons and a step by step trace, without writing audit rows or touching rate and budget state. It supports what-if overrides (extra permissions, other delegation chains, a budget cost), `simulateMany` for agent by action matrices, and `effectivePermissions`. The opt-in `simulator()` plugin mounts the admin-only `POST /agents/:id/simulate`, and the CLI gains `theauth simulate` and `theauth permissions`. Resource matching and constraint evaluation moved into shared helpers in `policy/abac.ts` so `authorize()` and the simulator run the same code; `authorize()` behavior is unchanged.
- 20aafa0: Pluggable secondary storage, hardened device auth, CLI login, agent registration tokens.

  - New `secondaryStorage` config with memory, database, Cloudflare KV, Redis-compatible and custom adapters, plus per-feature overrides. `kvStore`, `KVStore` and `RateLimitStore` keep working.
  - Security: `rateLimit()` no longer trusts `x-forwarded-for` by default. Set `trustedProxyCount` or `trustedHeader`. Behind a proxy without either, all clients share one bucket.
  - Security: device authorization takes the approving user from the authenticated session, never from the request body. The approval endpoint rejects cross-origin and non-JSON requests.
  - Device codes are stored hashed, user code guessing is limited per user, `slow_down` persists, and a granted code can be exchanged once. The token endpoint returns an `access_token` when a session manager or `issueToken` is configured.
  - `rateLimit()` now covers `/mcp/token`, `/mcp/register` and the device endpoints, with an optional per `client_id` key. `theauth.plugins.runRequestHooks()` is new, and `plugins.handleRequest` now runs `onRequest` hooks (they were collected but never invoked).
  - CLI: `theauth login`, `logout`, `whoami` and an exported `loginWithDeviceFlow` helper.
  - New `agentRegistration()` plugin: one-time, scoped, expiring tokens that let a headless agent register itself.

### Patch Changes

- 4e37e17: Security: the framework adapters no longer serve the management routes anonymously.

  BREAKING (adapters): `/agents`, `/delegations`, `/audit`, `/dashboard` and `POST /authorize` now require an authenticated caller. Pass `authenticate: (request) => ({ id }) | null` to the adapter, or configure `auth.session` on `createTheAuth` to accept any valid session. With neither, the adapter throws when it is created. For local development only, `allowUnauthenticated: true` restores the old behavior and logs a warning. `/authorize/token`, MCP, password reset, email verification and plugin routes are unchanged.

  Other fixes:

  - hono and fastify: plugin routes now work when the adapter is mounted under a prefix (`app.route("/x", theAuthHono(...))`, `register(plugin, { prefix })`) instead of returning 404.
  - core: `plugins: [magicLink(...)]` (and the email OTP, 2FA, passkey, API key and organization plugins) now create their tables, matching the config-key form.
  - core: new `createAdapterGuard` and `isProtectedAdapterPath` exports used by every adapter.
  - create-theauth-app: templates pin `@glinr/*` packages to the versions in this release instead of stale ranges, list `sql.js` (the driver behind `provider: "sqlite"`) and `zod`, and the hono-mcp template protects its management routes with an `ADMIN_API_KEY`. The next-saas catch-all route now passes the TheAuth instance to the adapter.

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
  - @glinr/theauth-hono@5.0.0

## 0.2.0

### Minor Changes

- 02a8500: Add `theauth codemod rename`, a dry-run-by-default codemod that migrates `Kavach*` identifiers, old import paths and `KAVACH_*` env vars to their TheAuth names, and reports `X-Kavach-` headers, `kavach_` table names and other leftover mentions for manual review. Pass `--write` to apply and `--include-env` to also rewrite `.env*` files and docs.
- 0fa5b1e: Remove the legacy KavachOS naming. The deprecated `Kavach*` and `createKavach` exports are gone: use `TheAuth*` and `createTheAuth`. Environment variables are now `THEAUTH_*`, webhook headers `X-TheAuth-*`, cookies and the default API route use `theauth`, and database tables are `theauth_*` (existing `kavach_*` tables are renamed in place by `createTables`, no data is lost). `Auth*` aliases remain deprecated.

### Patch Changes

- Updated dependencies [960fe89]
- Updated dependencies [dfd31f9]
- Updated dependencies [5e53bdb]
- Updated dependencies [0fa5b1e]
- Updated dependencies [9861742]
  - @glinr/theauth@0.6.0
  - @glinr/theauth-hono@4.0.0

## 0.1.5

### Patch Changes

- Updated dependencies
  - @glinr/theauth@0.5.0
  - @glinr/theauth-hono@4.0.0

## 0.1.4

### Patch Changes

- Updated dependencies
  - theauth@0.4.2
  - @glinr/theauth-hono@3.0.2

## 0.1.3

### Patch Changes

- Updated dependencies
  - theauth@0.4.1
  - @glinr/theauth-hono@3.0.1

## 0.1.2

### Patch Changes

- Updated dependencies
  - theauth@0.4.0
  - @glinr/theauth-hono@3.0.0

## 0.1.1

### Patch Changes

- Updated dependencies
  - theauth@0.3.0
  - @glinr/theauth-hono@2.0.0

## 0.1.0

### Minor Changes

- 94804ec: Launch release: promote core and primary client-facing packages to the 0.1 line.

  Highlights:

  - Stabilize package exports and build artifacts for launch.
  - Ship improved CLI version handling and launch docs.
  - Keep adapters/plugins/dashboard on existing release tracks for a separate coordinated versioning pass.

### Patch Changes

- Updated dependencies [94804ec]
- Updated dependencies [94804ec]
  - theauth@0.1.0
  - @glinr/theauth-hono@1.0.0
