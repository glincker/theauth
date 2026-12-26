---
"@glinr/theauth": major
"@glinr/theauth-gateway": patch
"@glinr/theauth-cli": patch
---

Safer defaults for device approval, the OIDC provider, SIWE, SSO, phone sign-in and credentials. Upgrade soon.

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
