---
"@glinr/theauth": minor
"@glinr/theauth-gateway": minor
"@glinr/theauth-cli": patch
"@glinr/create-theauth-app": patch
---

Stricter authorization defaults. Several of these change what an existing setup accepts, so read the ones you use. Each item names the option that restores the earlier behavior where there is one.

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
- `@glinr/theauth-gateway` needs `@glinr/theauth` 2.2.0 or later.
- Every stored MCP client with another redirect scheme is refused at authorization, unless it is a client ID metadata document or listed in `preRegisteredClients`.
- A2A handlers receive `{ agentId, taskStore }` as an added argument. Write tasks with `context.taskStore`: with `authenticate` set, a new task that a handler writes to its own store object or to `server.taskStore` has no owner and is refused.
- `discoverInstance` fetches only public https hosts, so `http://localhost` no longer works.
- Gateway policies that list permissions always need a token, also with `requireAuth: false` or `public: true`.
- The gateway asks for proof of possession when an agent token is bound to a key or certificate, and accepts the `DPoP` scheme.
