---
"@glinr/theauth": major
---

Tighter checks for credentials, sessions, DIDs and MCP and OIDC tokens. Upgrade soon.

Before you upgrade:

- `verifyPresentation(vp, key)` uses `key` for the presentation only. Credential issuers are resolved with `resolveDidKey`, or pass `{ issuerKeyJwk }`. A `did:key` issuer that owns `key` still works.
- `holder` is `null` for an unsigned presentation, and must equal the signer of a JWT one.
- `did.verifyPresentation` needs `{ audience }` for a presentation that has one, and both DID checks need an active agent.
- `PATCH /auth/session/fields` writes only keys in `clientWritable` (default none), and both routes work only on your own sessions.
- `limited` federation trust passes read-only permissions, or the strings in `allowedPermissions`.
- Reusing a rotated JWT session refresh token ends the user's other refresh tokens.
- The OIDC provider refuses `refresh_token` for clients not registered for that grant.
- Two concurrent OIDC refreshes with one token now end that token's family, including what the winner received.

Also: banned users can no longer refresh or redeem `jwt-bearer` and `client_credentials` grants, a `resource` array in an assertion is enforced, ephemeral session budgets hold under parallel calls and end with their agent, token endpoints no longer fetch unknown client metadata, a replayed OIDC code ends its refresh token, JWT credentials honor `expirationDate`, `did:web` hosts cannot carry a path, and vault results include `tokenScopes`.

Also changed:

- The low-level `verifyPresentation(jwt, publicKeyJwk)` and the VC verifier refuse a presentation with `aud` unless you pass the expected `audience`.
- A key you pass for a `did:key` issuer or holder must be that DID's key. For other DIDs it must match what `resolveDidKey` returns, and `holder` is `null` when the DID cannot be resolved.
- `limited` federation trust reads a leading verb only as `read:<resource>`.
- An MCP module created without `auth` has no user table, so its `jwt-bearer` and `client_credentials` grants do not check for bans.
- An authorization code can only be spent by the client it was issued to.
