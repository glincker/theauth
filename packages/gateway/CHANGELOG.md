# @glinr/theauth-gateway

## 5.0.0

### Major Changes

- ca021a0: Core 3.0.0. Adapters and plugins accept core 2.x and 3.x. The email and gateway packages need core 3.0.0 or later.

### Minor Changes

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

### Patch Changes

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

## 4.2.0

### Minor Changes

- fe7e6c6: Input provenance end to end.

  - Content hashes in `input_provenance` are now HMAC-SHA-256 under an HKDF subkey of the audit key (version tag `hv: 2`). Old plain hashes still match. `hashInputContent(content, auditKey)` takes the key now, `hashInputContentPlain` is the old function (breaking for callers that hashed themselves, see `docs/upgrading-to-2.mdx`).
  - `audit.query({ provenance: { content } })` hashes on the server and matches keyed and plain rows. `AuditEntry.inputs` exposes the recorded sources.
  - `POST /authorize` and `POST /authorize/token` accept `inputs` or a `TheAuth-Inputs` header. `GET /audit` takes `provenanceKind`, `provenanceHash` and `provenanceContent`. `sdks/openapi.json` is regenerated.
  - Gateway reads `TheAuth-Inputs`, records it on permission checks and audit entries, and strips it before the upstream. The admin MCP server reads `_meta["io.theauth/inputs"]` and `query_audit` takes provenance filters.
  - `theauth audit query` with `--provenance <kind>[:<hash>]` and `--input-content`, and an Inputs column with chips on the dashboard audit page.
  - `policy.taint.inputLabels` (off by default) turns the kinds of `context.inputs` into `input:<kind>` call labels, so a taint rule can hold a tool such as `tool:exec` for approval after a retrieved document was in context.

### Patch Changes

- 96ae5ef: Widen the `@glinr/theauth` peer range from `<2.0.0` to `<3.0.0` so these packages install next to core 2.x without a peer warning.

## 4.1.0

### Minor Changes

- bf41bbb: Add `theauth dev` (zero-config local first run), a Cloudflare Workers template, an opt-in `adminApi` plugin with an admin MCP server (read-only by default, writes gated by approval), a black-box agent-auth conformance suite, and LangGraph and Mastra approval wrappers.

  Breaking behavior in the gateway: the client `Authorization` and `DPoP` headers are no longer forwarded to the upstream by default. Opt out with `--forward-auth` or `stripAuthHeader: false`. The gateway also gains an MCP mode, a 10 MiB request body limit, a 30 second upstream header timeout, and hop-by-hop and `X-Forwarded-*` header handling. Core gains a browser-safe `@glinr/theauth/browser` entry.

## 4.0.2

### Patch Changes

- 1fa2338: Resolve the client IP through the trusted proxy helper.
- 1fa2338: Expose trustedProxy in the gateway config file and CLI.

## 4.0.1

### Patch Changes

- 8997cae: Package metadata: add `engines` (Node 20+) and npm provenance to `publishConfig`, refresh the CLI description and keywords, and document MCP client setup in the gateway README.

## 4.0.0

### Minor Changes

- 0fa5b1e: Remove the legacy KavachOS naming. The deprecated `Kavach*` and `createKavach` exports are gone: use `TheAuth*` and `createTheAuth`. Environment variables are now `THEAUTH_*`, webhook headers `X-TheAuth-*`, cookies and the default API route use `theauth`, and database tables are `theauth_*` (existing `kavach_*` tables are renamed in place by `createTables`, no data is lost). `Auth*` aliases remain deprecated.

### Patch Changes

- c2b5daf: The gateway CLI now enables agents when it creates its TheAuth instance, so a fresh database gets the agent, audit and related tables at startup and the first agent call no longer fails with "no such table". The legacy table rename step in core is unchanged.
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
