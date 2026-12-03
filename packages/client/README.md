# @glinr/theauth-client

[npm](https://www.npmjs.com/package/@glinr/theauth-client) · [Source](https://github.com/glincker/theauth/tree/main/packages/client) · [Docs](https://docs.theauth.dev/client-sdk) · [All packages](https://github.com/glincker/theauth#packages)

Zero-dependency TypeScript REST client for the theAuth API.

[![npm](https://img.shields.io/npm/v/@glinr/theauth-client?style=flat-square)](https://www.npmjs.com/package/@glinr/theauth-client)

Part of [theAuth](https://theauth.dev), open-source auth for AI agents and humans. Docs: [docs.theauth.dev](https://docs.theauth.dev).

## Install

```bash
npm install @glinr/theauth-client
```

## Usage

Works in Node.js, Cloudflare Workers, Deno, and the browser.

```ts
import { createTheAuthClient, TheAuthApiError } from '@glinr/theauth-client';

const theauth = createTheAuthClient({
  baseUrl: 'https://auth.yourapp.com',
  token: process.env.THEAUTH_API_KEY,
});

// Authorize an action with the agent's bearer token
const result = await theauth.authorizeByToken(incomingToken, { action: 'read', resource: 'data' });

if (!result.allowed) {
  throw new Error(result.reason ?? 'Unauthorized');
}

// Manage agents (ownerId is the user who owns the agent)
const agent = await theauth.agents.create({
  ownerId: 'user_123',
  name: 'my-bot',
  type: 'service',
  permissions: [{ resource: 'data', actions: ['read'] }],
});
const agents = await theauth.agents.list();

// Delegate a subset of permissions from one agent to another
await theauth.delegations.create({
  fromAgent: agent.id,
  toAgent: otherAgentId,
  permissions: [{ resource: 'data', actions: ['read'] }],
  expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
});
```

## Persistent sessions

For "keep me signed in", turn on `auth.session.persistent` on the server and pass the choice at sign in. The email and password routes honor it.

```ts
const store = createSessionStore({ emailPassword: true, storage: localStorage });
await store.signIn("ada@example.com", password, { remember: true });

// Refreshes once and retries once when the session has expired.
const res = await store.fetch("/api/projects");
```

`store.refreshSession()` calls `POST /auth/session/refresh` directly. Only one refresh runs at a time in a tab, and `navigator.locks` serializes tabs. Outside secure contexts a storage lease stands in. A network error or a 5xx on refresh keeps the session, so do not send the user to the login page for those. Tabs share sign in and sign out; `tabs: { sync: false }` turns that off.

After a refresh the store drops its stored bearer token and relies on the cookie. Reconnect any stream of your own once `refreshSession()` succeeds. Without the store, use `createSessionRefresher()`.

## DPoP (RFC 9449)

```typescript
import { createDPoPClient } from "@glinr/theauth-client";

const dpop = await createDPoPClient(); // generates an ES256 key pair via WebCrypto
const tokenRes = await dpop.fetch("https://auth.example.com/api/auth/mcp/token", {
  method: "POST",
  headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({ grant_type: "authorization_code", code, code_verifier }),
});
const { access_token } = await tokenRes.json();

// Resource request: sends `Authorization: DPoP <token>` and a proof with `ath`.
await dpop.fetch("https://mcp.example.com/tools", undefined, { accessToken: access_token });
```

The helper caches the server `DPoP-Nonce` per origin and retries once on `use_dpop_nonce`.
Pass `keyPair` to reuse a stored `CryptoKeyPair`; `dpop.thumbprint()` returns the `jkt` value.

## theauth-go client

A typed client for servers built on `theauth-go` (default mount `/auth`). Every call returns `{ success, data }` or `{ success: false, error: { code, message, status, retryAfter? } }` and never throws.

```ts
import { createTheAuthGoClient } from "@glinr/theauth-client";

const auth = createTheAuthGoClient({ baseUrl: "https://api.example.com", basePath: "/auth" });

const res = await auth.login({ email, password });
if (res.success && res.data.status === "mfa_required") {
  await auth.totp.verify(code);
}

await auth.passkeys.register("Work laptop");
await auth.passkeys.login();
const { data: user } = await auth.session.get();
```

Requests send `credentials: "include"` so the session cookie works cross-origin. Pass `fetch`, `headers` or `credentials` to override. Routes the server does not expose yet are listed in `MISSING.md`.

With persistent sessions on the server, pass `remember: true` to `login`, `signup` or `passkeys.login`. A cookie request that answers `session_expired` refreshes once and retries once; `autoRefresh: false` turns that off, and bearer requests never refresh. To refresh by hand, use `createSessionRefresher({ basePath: "/auth", refreshPath: "/session/refresh" })`.

Further namespaces: `session.list/revoke/revokeOthers`, `changePassword`, `stepUp.verify/passkey`, `apiTokens.list/mint/revoke/current/revokeCurrent`, `agents.list/register/revoke`, `delegations.list/grant/revoke`, `device.code/token/poll/info/approve/deny`, `bootstrap.status`, `totp.status/regenerateRecoveryCodes`, `passkeys.rename`, and `signup({ setupToken })` (sent as `X-Setup-Token`).

```ts
import { isRecentAuthRequired, isThrottleError } from "@glinr/theauth-client";

const r = await auth.apiTokens.revoke(id);
if (!r.success && isRecentAuthRequired(r.error)) {
  await auth.stepUp.verify({ method: "password", password });
}
if (!r.success && isThrottleError(r.error)) {
  wait(r.error.retryAfter); // rate_limited or account_locked, seconds from Retry-After
}

const dc = await auth.device.code({ clientName: "my-cli" });
const token = await auth.device.poll({ deviceCode: dc.data.deviceCode, interval: dc.data.interval, expiresIn: dc.data.expiresIn });
```

`device.poll` waits `interval` seconds between attempts, adds 5 on `slow_down`, and stops on any other error (`access_denied`, `expired_token`). Device endpoints use the RFC 8628 `{ error, error_description }` body; the client maps it to the same `code` and `message` fields.

### Bearer mode and agents

```ts
const auth = createTheAuthGoClient({ getToken: () => process.env.THEAUTH_TOKEN });
const me = await auth.apiTokens.current(); // GET /auth/tokens/current, bearer-only
if (!me.success && isBearerRequired(me.error)) {
  // a cookie session called a bearer-only route (403 auth.bearer_required)
}
await auth.apiTokens.revokeCurrent();
```

`agents` and `delegations` call `/auth/account/*`, which the server mounts only with AccountUX enabled and a cookie session.

### Route drift guard

`routes.manifest.json` lists the Go routes the client targets, with the theauth-go commit it was curated from. `tests/route-drift.test.ts` fails when a client method hits a path or verb that is not in it. `tools/route-manifest` (repo root) is a standard-library Go program that scans a theauth-go checkout for chi registrations so the Go repo can regenerate the file in CI.

## Error handling

```ts
try {
  await theauth.authorizeByToken(token, { action: 'read', resource: 'data' });
} catch (err) {
  if (err instanceof TheAuthApiError) {
    console.error(err.status, err.code);
  }
}
```

## Docs

[https://docs.theauth.dev/client-sdk](https://docs.theauth.dev/client-sdk)

## Community

[![Discord](https://img.shields.io/discord/829168897080557579?style=flat-square&logo=discord&logoColor=white&label=discord&color=5865F2)](https://discord.gg/Ar5pcaZB99)

Questions and help in the `#theauth` forum on the [GLINR Discord](https://discord.gg/Ar5pcaZB99).

## License

MIT

<!-- theauth:links -->
## Learn more

- [Client SDK](https://docs.theauth.dev/client-sdk)
- [Quickstart](https://docs.theauth.dev/quickstart)
- [All packages](https://github.com/glincker/theauth#packages)
- [GitHub Discussions](https://github.com/glincker/theauth/discussions) for questions
- [Report a security issue](https://github.com/glincker/theauth/blob/main/SECURITY.md)
