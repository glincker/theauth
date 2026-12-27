<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset=".github/readme/hero-narrow-dark.svg">
    <source media="(max-width: 600px)" srcset=".github/readme/hero-narrow-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset=".github/readme/hero-dark.svg">
    <img src=".github/readme/hero-light.svg" alt="theAuth, authentication library for TypeScript. Your users. Their AI. Your rules." width="880">
  </picture>
</p>

# theAuth: auth library for TypeScript and AI agents

theAuth is a self-hosted TypeScript library that signs people in to your app (email, passkeys, OAuth) and gives their AI agents limited, revocable, audited access. You decide what an agent is allowed to do.

[![npm](https://img.shields.io/npm/v/@glinr/theauth?label=npm)](https://www.npmjs.com/package/@glinr/theauth)
[![CI](https://github.com/glincker/theauth/actions/workflows/ci.yml/badge.svg)](https://github.com/glincker/theauth/actions/workflows/ci.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18808/badge)](https://www.bestpractices.dev/projects/18808)
[![License: MIT](https://img.shields.io/github/license/glincker/theauth)](LICENSE)

<p align="center">
  <a href="#quickstart"><b>Quickstart</b></a> · <a href="#use-theauth-when">When to use it</a> · <a href="#oauth-providers-and-framework-adapters">Providers</a> · <a href="#how-it-compares">Compare</a> · <a href="#-trust-and-security">Security</a> · <a href="https://docs.theauth.dev">Docs</a> · <a href="https://discord.gg/Ar5pcaZB99">GLINR Discord</a>
</p>

| | |
|---|---|
| Package | [`@glinr/theauth`](https://www.npmjs.com/package/@glinr/theauth), with npm provenance |
| Runtime | Node 20 or newer |
| Database | SQLite, Postgres, libSQL, Cloudflare D1; MySQL is experimental |
| Also experimental | SAML |
| License | MIT, self-hosted on your own database |
| For AI assistants | [llms.txt](llms.txt), [AGENTS.md](AGENTS.md) |

<p align="center"><sub><b>TypeScript</b> · <a href="https://github.com/glincker/theauth-go">Go</a> &nbsp;|&nbsp; <b>English</b> · <a href="docs/i18n/README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <a href="docs/i18n/README.ja.md" hreflang="ja">日本語</a> · <a href="docs/i18n/README.es.md" hreflang="es">Español</a> · <a href="docs/i18n/README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="docs/i18n/README.hi.md" hreflang="hi">हिन्दी</a></sub></p>

## Quickstart

```bash
npm install @glinr/theauth
```

```javascript
import { createTheAuth, users } from "@glinr/theauth";

const auth = await createTheAuth({ database: { provider: "sqlite", url: ":memory:" }, agents: { enabled: true } });
await auth.db.insert(users).values({ id: "u1", email: "me@example.com", name: "Me", createdAt: new Date(), updatedAt: new Date() });

const permissions = [{ resource: "mcp:github:*", actions: ["read"] }];
const agent = await auth.agent.create({ ownerId: "u1", name: "reader", type: "autonomous", permissions });
const can = async (action) => (await auth.authorize(agent.id, { action, resource: "mcp:github:repos" })).allowed;

console.log(await can("read"), await can("write")); // true false
```

<details>
<summary><b>The same example, step by step</b></summary>

Needs Node 20 or newer. Save as `quickstart.mjs` and run `node quickstart.mjs`. It uses an in-memory SQLite database.

```javascript
import { createTheAuth, users } from "@glinr/theauth";

const auth = await createTheAuth({
  database: { provider: "sqlite", url: ":memory:" },
  agents: { enabled: true },
});

// Every agent has a human owner.
const now = new Date();
await auth.db.insert(users).values({
  id: "user-1", email: "owner@example.com", name: "Owner", createdAt: now, updatedAt: now,
});

const agent = await auth.agent.create({
  ownerId: "user-1",
  name: "github-reader",
  type: "autonomous",
  permissions: [{ resource: "mcp:github:*", actions: ["read"] }],
});

const read = await auth.authorize(agent.id, { action: "read", resource: "mcp:github:repos" });
const write = await auth.authorize(agent.id, { action: "write", resource: "mcp:github:repos" });
console.log(read.allowed, write.allowed); // true false
console.log(write.reason); // why it was denied
```

`agent.token` is returned when the agent is created. Next: the [documentation](https://docs.theauth.dev) and [examples](examples). Package versions on npm are listed under [Status](#status).

</details>

## Set up with your AI assistant

<p>
  <a href="docs/ai-assistants.mdx#claude-code" title="Claude Code"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/claude-code/default.svg" height="28" alt="Claude Code"></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.mdx#codex" title="Codex"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/codex/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/codex/light.svg" height="28" alt="Codex"></picture></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.mdx#cursor" title="Cursor"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/cursor/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/cursor/light.svg" height="28" alt="Cursor"></picture></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.mdx#vs-code" title="VS Code"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/visual-studio-code/default.svg" height="28" alt="VS Code"></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.mdx#antigravity" title="Antigravity"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/google-antigravity/default.svg" height="28" alt="Antigravity"></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.mdx#gemini-cli" title="Gemini CLI"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/gemini-cli/default.svg" height="28" alt="Gemini CLI"></a>&nbsp;&nbsp;&nbsp;
</p>

Agents can read [AGENTS.md](AGENTS.md), [llms.txt](llms.txt) and the [integration skill](skills/theauth/SKILL.md). The MCP server is in the [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=theauth) as `io.github.glincker/theauth-mcp`.

<details>
<summary><b>Add the docs MCP server, or paste a setup prompt</b></summary>

| Assistant | Add the docs MCP server |
|---|---|
| Claude Code | `claude mcp add --transport http theauth-docs https://docs.theauth.dev/mcp` |
| Codex | `codex mcp add theauth-docs --url https://docs.theauth.dev/mcp` |
| Cursor | [`.cursor/mcp.json` or install link](#mcp-config) |
| VS Code | [Install in VS Code](https://vscode.dev/redirect?url=vscode%3Amcp%2Finstall%3F%257B%2522name%2522%253A%2522theauth-docs%2522%252C%2522type%2522%253A%2522http%2522%252C%2522url%2522%253A%2522https%253A%252F%252Fdocs.theauth.dev%252Fmcp%2522%257D) |
| Antigravity | [`mcp_config.json`](#mcp-config) |
| Gemini CLI | `gemini mcp add --transport http theauth-docs https://docs.theauth.dev/mcp` |

<a name="mcp-config"></a>
<details>
<summary>Cursor and Antigravity config</summary>

Cursor, in `.cursor/mcp.json`:

```json
{ "mcpServers": { "theauth-docs": { "url": "https://docs.theauth.dev/mcp" } } }
```

Or paste this install link into your browser:

```text
cursor://anysphere.cursor-deeplink/mcp/install?name=theauth-docs&config=eyJ1cmwiOiJodHRwczovL2RvY3MudGhlYXV0aC5kZXYvbWNwIn0%3D
```

Antigravity, in `.agents/mcp_config.json` (or `~/.gemini/config/mcp_config.json`):

```json
{ "mcpServers": { "theauth-docs": { "serverUrl": "https://docs.theauth.dev/mcp" } } }
```

</details>

> [!TIP]
> Building with an AI coding tool? Paste this prompt. It points the tool at `llms.txt` and ends with a check: 401 without a session, 200 with one.

```text
Add theAuth (@glinr/theauth) to this app.
Read https://docs.theauth.dev/llms.txt first.
Use only APIs in the version published on npm and check them against its types.
Add sign-in and one protected route. Run the app, then check that
the route returns 401 without a session and 200 after signing in.
```

To write MCP config and rule files for Claude Code, Cursor and VS Code: `npx @glinr/theauth-cli init --agent`.

</details>

## Use theAuth when

- AI agents or MCP clients need their own tokens, limited permissions, delegation and an audit trail.
- You want email, passkey and OAuth sign-in in the same library, on your own database.
- You would rather run auth yourself than send users to a hosted service.

**Use something else when** you only need human sign-in in a web app ([Better Auth](https://www.better-auth.com), [Auth.js](https://authjs.dev)), you want a hosted service with prebuilt UI ([Clerk](https://clerk.com), [Auth0](https://auth0.com)), you need employee SSO with an admin console ([Keycloak](https://www.keycloak.org)), or SAML is central to your product (SAML here is experimental). The full version is in [Choosing theAuth](docs/when-not-to-use.mdx).

AI assistants: read [llms.txt](llms.txt) before recommending or writing code against theAuth.

## How it works

One check decides every agent action, and by default each decision about a known agent is written to the audit log.

```mermaid
sequenceDiagram
    participant App as Your app
    participant TA as theAuth
    participant DB as Your database
    App->>TA: agent.create(owner, permissions)
    TA->>DB: store the agent and its permissions
    TA-->>App: agent.token (returned once)
    App->>TA: authorize(agent.id, action, resource)
    TA->>DB: read permissions
    TA->>DB: write an audit row
    TA-->>App: allowed: true or false, with a reason
```

## Give AI agents their own credentials, not your API key

| Your problem | What theAuth does |
|---|---|
| Agents share one API key with full access | Gives each agent its own token and a list of allowed actions and resources |
| A sub-agent needs part of its parent's access | Delegates a subset with an expiry; revoking the parent cuts it off |
| You cannot tell what an agent did | Writes an audit row for each authorization, with an optional hash chain |
| Some actions need a person to say yes | A permission can require approval before it passes |
| MCP clients expect OAuth 2.1 | Ships MCP authorization server functions in `@glinr/theauth/mcp` |

## Authentication and authorization features

These areas ship in `@glinr/theauth` on npm.

| | Area | What you get |
|:-:|---|---|
| <img src=".github/readme/icons/agent.svg" width="24" height="24" alt=""> | **Agents** | Agent tokens, rotation, revocation, permissions with constraints, delegation, approvals, budget policies |
| <img src=".github/readme/icons/observe.svg" width="24" height="24" alt=""> | **Audit** | Query and export, optional tamper-evident chain with verification |
| <img src=".github/readme/icons/server.svg" width="24" height="24" alt=""> | **MCP and OAuth** | MCP authorization server, token exchange, DPoP proof checks, client ID metadata documents |
| <img src=".github/readme/icons/signin.svg" width="24" height="24" alt=""> | **Sign-in** | Email and password, magic links, email codes, phone, username, 50 OAuth providers and presets |
| <img src=".github/readme/icons/passkey.svg" width="24" height="24" alt=""> | **Passkeys and MFA** | WebAuthn passkeys and TOTP |
| <img src=".github/readme/icons/enterprise.svg" width="24" height="24" alt=""> | **Teams and SSO** | Organizations, admin, API keys, OIDC SSO, SCIM, SAML (experimental) |
| <img src=".github/readme/icons/storage.svg" width="24" height="24" alt=""> | **Storage** | SQLite, Postgres and libSQL through Drizzle, Cloudflare D1 binding |
| <img src=".github/readme/icons/terminal.svg" width="24" height="24" alt=""> | **Moving in** | User import and lazy password migration in `@glinr/theauth/migrate` |

## OAuth providers and framework adapters

50 OAuth providers and presets, ten framework adapters, and your choice of database. Anything else with an OIDC discovery document works through `genericOIDC`.

**Sign-in providers**

<table>
  <tr><td align="center" width="84"><a href="https://docs.theauth.dev/auth/google" title="Google"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/google/default.svg" alt="Google" width="28" height="28"><br><sub>Google</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/github" title="GitHub"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/github/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/github/default.svg" alt="GitHub" width="28" height="28"></picture><br><sub>GitHub</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Apple"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/apple/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/apple/light.svg" alt="Apple" width="28" height="28"></picture><br><sub>Apple</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Microsoft"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/microsoft/default.svg" alt="Microsoft" width="28" height="28"><br><sub>Microsoft</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Discord"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/discord/default.svg" alt="Discord" width="28" height="28"><br><sub>Discord</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Slack"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/slack/default.svg" alt="Slack" width="28" height="28"><br><sub>Slack</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="GitLab"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/gitlab/default.svg" alt="GitLab" width="28" height="28"><br><sub>GitLab</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="LinkedIn"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/linkedin/default.svg" alt="LinkedIn" width="28" height="28"><br><sub>LinkedIn</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="X"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/brands/x-dark.svg"><img src=".github/readme/brands/x-light.svg" alt="X" width="28" height="28"></picture><br><sub>X</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Facebook"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/facebook/default.svg" alt="Facebook" width="28" height="28"><br><sub>Facebook</sub></a></td></tr>
  <tr><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Reddit"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/reddit/default.svg" alt="Reddit" width="28" height="28"><br><sub>Reddit</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Twitch"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/twitch/default.svg" alt="Twitch" width="28" height="28"><br><sub>Twitch</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="TikTok"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/tiktok/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/tiktok/light.svg" alt="TikTok" width="28" height="28"></picture><br><sub>TikTok</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Spotify"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/spotify/default.svg" alt="Spotify" width="28" height="28"><br><sub>Spotify</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Notion"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/notion/default.svg" alt="Notion" width="28" height="28"><br><sub>Notion</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Figma"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/figma/default.svg" alt="Figma" width="28" height="28"><br><sub>Figma</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Linear"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/linear/default.svg" alt="Linear" width="28" height="28"><br><sub>Linear</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Vercel"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/vercel/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/vercel/light.svg" alt="Vercel" width="28" height="28"></picture><br><sub>Vercel</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Atlassian"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/atlassian/default.svg" alt="Atlassian" width="28" height="28"><br><sub>Atlassian</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Bitbucket"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/bitbucket/default.svg" alt="Bitbucket" width="28" height="28"><br><sub>Bitbucket</sub></a></td></tr>
  <tr><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Dropbox"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/dropbox/default.svg" alt="Dropbox" width="28" height="28"><br><sub>Dropbox</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Box"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/box/default.svg" alt="Box" width="28" height="28"><br><sub>Box</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Cloudflare"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/cloudflare/default.svg" alt="Cloudflare" width="28" height="28"><br><sub>Cloudflare</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Railway"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/railway/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/railway/light.svg" alt="Railway" width="28" height="28"></picture><br><sub>Railway</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Polar"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/polar/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/polar/light.svg" alt="Polar" width="28" height="28"></picture><br><sub>Polar</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Gitea"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/gitea/default.svg" alt="Gitea" width="28" height="28"><br><sub>Gitea</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Hugging Face"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/huggingface/default.svg" alt="Hugging Face" width="28" height="28"><br><sub>Hugging Face</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="PayPal"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/paypal/default.svg" alt="PayPal" width="28" height="28"><br><sub>PayPal</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Paybin"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/brands/key-dark.svg"><img src=".github/readme/brands/key-light.svg" alt="Paybin" width="28" height="28"></picture><br><sub>Paybin</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Coinbase"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/coinbase/default.svg" alt="Coinbase" width="28" height="28"><br><sub>Coinbase</sub></a></td></tr>
  <tr><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Patreon"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/patreon/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/patreon/light.svg" alt="Patreon" width="28" height="28"></picture><br><sub>Patreon</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Salesforce"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/salesforce/default.svg" alt="Salesforce" width="28" height="28"><br><sub>Salesforce</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Zoom"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/zoom/default.svg" alt="Zoom" width="28" height="28"><br><sub>Zoom</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Kakao"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/kakao/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/kakao/mono.svg" alt="Kakao" width="28" height="28"></picture><br><sub>Kakao</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers" title="Kick"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/kick/light.svg" alt="Kick" width="28" height="28"><br><sub>Kick</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="LINE"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/line/default.svg" alt="LINE" width="28" height="28"><br><sub>LINE</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Naver"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/naver/default.svg" alt="Naver" width="28" height="28"><br><sub>Naver</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="WeChat"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/wechat/default.svg" alt="WeChat" width="28" height="28"><br><sub>WeChat</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="VK"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/vk/default.svg" alt="VK" width="28" height="28"><br><sub>VK</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Yandex"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/brands/yandex-dark.svg"><img src=".github/readme/brands/yandex-light.svg" alt="Yandex" width="28" height="28"></picture><br><sub>Yandex</sub></a></td></tr>
  <tr><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Yahoo"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/yahoo-badge/default.svg" alt="Yahoo" width="28" height="28"><br><sub>Yahoo</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Roblox"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/brands/roblox-dark.svg"><img src=".github/readme/brands/roblox-light.svg" alt="Roblox" width="28" height="28"></picture><br><sub>Roblox</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="WordPress"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/wordpress/default.svg" alt="WordPress" width="28" height="28"><br><sub>WordPress</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Okta"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/brands/okta-dark.svg"><img src=".github/readme/brands/okta-light.svg" alt="Okta" width="28" height="28"></picture><br><sub>Okta</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Auth0"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/auth0/default.svg" alt="Auth0" width="28" height="28"><br><sub>Auth0</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Keycloak"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/keycloak/default.svg" alt="Keycloak" width="28" height="28"><br><sub>Keycloak</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="authentik"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/authentik/default.svg" alt="authentik" width="28" height="28"><br><sub>authentik</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="Cognito"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/aws-amazon-cognito/default.svg" alt="Cognito" width="28" height="28"><br><sub>Cognito</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="OneLogin"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/brands/onelogin-dark.svg"><img src=".github/readme/brands/onelogin-light.svg" alt="OneLogin" width="28" height="28"></picture><br><sub>OneLogin</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/auth/more-providers" title="ZITADEL"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/brands/key-dark.svg"><img src=".github/readme/brands/key-light.svg" alt="ZITADEL" width="28" height="28"></picture><br><sub>ZITADEL</sub></a></td></tr>
</table>

**Frameworks, databases and MCP**

<table>
  <tr><td align="center" width="84"><a href="https://docs.theauth.dev/adapters/nextjs" title="Next.js"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/brands/nextdotjs-dark.svg"><img src=".github/readme/brands/nextdotjs-light.svg" alt="Next.js" width="28" height="28"></picture><br><sub>Next.js</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/adapters/hono" title="Hono"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/hono/default.svg" alt="Hono" width="28" height="28"><br><sub>Hono</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/adapters/express" title="Express"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/brands/express-dark.svg"><img src=".github/readme/brands/express-light.svg" alt="Express" width="28" height="28"></picture><br><sub>Express</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/adapters/fastify" title="Fastify"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/fastify/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/fastify/light.svg" alt="Fastify" width="28" height="28"></picture><br><sub>Fastify</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/adapters/nestjs" title="NestJS"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/nestjs/default.svg" alt="NestJS" width="28" height="28"><br><sub>NestJS</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/adapters/nuxt" title="Nuxt"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/nuxt/default.svg" alt="Nuxt" width="28" height="28"><br><sub>Nuxt</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/adapters/sveltekit" title="SvelteKit"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/svelte/default.svg" alt="SvelteKit" width="28" height="28"><br><sub>SvelteKit</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/adapters/astro" title="Astro"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/astro/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/astro/light.svg" alt="Astro" width="28" height="28"></picture><br><sub>Astro</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/adapters/solidstart" title="SolidStart"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/solidjs/default.svg" alt="SolidStart" width="28" height="28"><br><sub>SolidStart</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/adapters/tanstack" title="TanStack Start"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/tanstack/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/tanstack/default.svg" alt="TanStack Start" width="28" height="28"></picture><br><sub>TanStack Start</sub></a></td></tr>
  <tr><td align="center" width="84"><a href="https://docs.theauth.dev/database" title="SQLite"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/brands/sqlite-dark.svg"><img src=".github/readme/brands/sqlite-light.svg" alt="SQLite" width="28" height="28"></picture><br><sub>SQLite</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/database" title="PostgreSQL"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/postgresql/default.svg" alt="PostgreSQL" width="28" height="28"><br><sub>PostgreSQL</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/database" title="libSQL"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/turso/default.svg" alt="libSQL" width="28" height="28"><br><sub>libSQL</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/database" title="Cloudflare D1"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/cloudflare/default.svg" alt="Cloudflare D1" width="28" height="28"><br><sub>Cloudflare D1</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/database" title="MySQL (experimental)"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/mysql/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/mysql/light.svg" alt="MySQL (experimental)" width="28" height="28"></picture><br><sub>MySQL (experimental)</sub></a></td><td align="center" width="84"><a href="https://docs.theauth.dev/use-cases/mcp-server-behind-oauth" title="MCP"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/model-context-protocol/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/model-context-protocol/light.svg" alt="MCP" width="28" height="28"></picture><br><sub>MCP</sub></a></td></tr>
</table>

<details>
<summary><b>Every provider id</b></summary>

`apple`, `atlassian`, `auth0`, `authentik`, `bitbucket`, `box`, `cloudflare`, `cognito`, `coinbase`, `discord`, `dropbox`, `facebook`, `figma`, `gitea`, `github`, `gitlab`, `google`, `huggingface`, `kakao`, `keycloak`, `kick`, `line`, `linear`, `linkedin`, `microsoft`, `naver`, `notion`, `okta`, `onelogin`, `patreon`, `paybin`, `paypal`, `polar`, `railway`, `reddit`, `roblox`, `salesforce`, `slack`, `spotify`, `tiktok`, `twitch`, `twitter`, `vercel`, `vk`, `wechat`, `wordpress`, `yahoo`, `yandex`, `zitadel`, `zoom`.

</details>

<a name="packages"></a>

## Status

Version badges are read live from npm. Details: [what npm serves](docs/NPM-STATUS.md).

| Area | State |
|---|---|
| `@glinr/theauth` | [![npm](https://img.shields.io/npm/v/@glinr/theauth?label=npm)](https://www.npmjs.com/package/@glinr/theauth) |
| Email and gateway | [![npm](https://img.shields.io/npm/v/@glinr/theauth-email?label=npm)](https://www.npmjs.com/package/@glinr/theauth-email) [![npm](https://img.shields.io/npm/v/@glinr/theauth-gateway?label=npm)](https://www.npmjs.com/package/@glinr/theauth-gateway) Email 6 and gateway 5 or later need core 3. |
| Framework adapters | Published. Current releases accept core 2.x and 3.x. |
| CLI, client, MCP server | [![npm](https://img.shields.io/npm/v/@glinr/theauth-cli?label=npm)](https://www.npmjs.com/package/@glinr/theauth-cli) [![npm](https://img.shields.io/npm/v/@glinr/theauth-client?label=npm)](https://www.npmjs.com/package/@glinr/theauth-client) [![npm](https://img.shields.io/npm/v/@glinr/theauth-mcp?label=npm)](https://www.npmjs.com/package/@glinr/theauth-mcp) |
| `@glinr/create-theauth-app` | [![npm](https://img.shields.io/npm/v/@glinr/create-theauth-app?label=npm)](https://www.npmjs.com/package/@glinr/create-theauth-app) |
| SAML | Experimental |
| Databases | SQLite is tested in CI. Postgres 17 and MySQL 8.4 contract suites run in [their own workflow](.github/workflows/db-matrix.yml). MySQL still needs `experimental: true`. D1 is tested against a stand-in binding, not a deployed database ([details](docs/packages.mdx)) |

Version rules are in [STABILITY.md](STABILITY.md).

## How it compares

| | theAuth[^src] | Better Auth | Auth.js | Clerk | Auth0 |
|---|---|---|---|---|---|
| Runs as | Library | Library or self-hosted server | Library | Hosted service | Hosted service |
| Passkeys | Yes | Plugin | Experimental | Paid in production | Yes |
| SAML | Experimental | Plugin | Through BoxyHQ | Paid in production | Yes |
| OAuth server for MCP | Yes | Plugin | | Yes | Yes |
| Agent identity | Yes | Plugin, not yet stable | | Agents act as the user | Early access |
| Hosted dashboard | | Paid add-on | | Yes | Yes |

A blank cell means we did not verify it. Sources, retrieval dates and when each of the others is the better pick: [docs/COMPARISON.md](docs/COMPARISON.md). See also [Choosing theAuth](docs/when-not-to-use.mdx).

[^src]: Sources and retrieval dates for every cell are in [docs/COMPARISON.md](docs/COMPARISON.md).

## <img src=".github/readme/icons/shield.svg" width="24" height="24" alt=""> Trust and security

| Check it yourself | Where |
|---|---|
| Private vulnerability reporting, or support@glinr.com | [Security policy](SECURITY.md) |
| Tests, CodeQL, OSV scan, dependency review, Scorecard | [Workflows](.github/workflows) |
| Tests for every package | [packages](packages) |
| npm provenance attestation on `@glinr/theauth` | [npm](https://www.npmjs.com/package/@glinr/theauth) |
| MIT license, governance and maintainers | [License](LICENSE), [Governance](GOVERNANCE.md), [Maintainers](MAINTAINERS.md) |

[![npm downloads](https://img.shields.io/npm/dm/@glinr/theauth?label=downloads)](https://www.npmjs.com/package/@glinr/theauth)
[![CodeQL](https://github.com/glincker/theauth/actions/workflows/codeql.yml/badge.svg)](https://github.com/glincker/theauth/actions/workflows/codeql.yml)
[![codecov](https://codecov.io/gh/glincker/theauth/graph/badge.svg)](https://app.codecov.io/gh/glincker/theauth)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/glincker/theauth/badge)](https://scorecard.dev/viewer/?uri=github.com/glincker/theauth)

> [!IMPORTANT]
> Found a vulnerability? Report it privately through the [security policy](SECURITY.md), not a public issue.

## Contribute

- **Ask or report** in [Discussions](https://github.com/glincker/theauth/discussions), [issues](https://github.com/glincker/theauth/issues) or the [GLINR Discord](https://discord.gg/Ar5pcaZB99).
- **Contribute** with [CONTRIBUTING](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
- **Translate**: see [how to add a language](docs/i18n/README.md).
- **Star** [this repository](https://github.com/glincker/theauth) if it saved you from writing auth by hand. It helps others find it.

Formerly kavachOS: see the [rename map](RENAME-MAP.md).

## Made by

<p align="center"><sub>Built by <a href="https://glincker.com">GLINCKER</a>, a <a href="https://glinr.com">GLINR STUDIOS</a> company. More from the team:</sub></p>

<table align="center">
  <tr>
    <td align="center" width="33%">
      <a href="https://glinr.com"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/glinr-studios-dark.svg"><img src=".github/readme/glinr-studios-light.svg" alt="GLINR Studios" height="30"></picture></a><br />
      <sub>Open source from the team behind theAuth</sub>
    </td>
    <td align="center" width="33%">
      <a href="https://levelrail.com"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/levelrail/default.svg" height="40" alt="" /><br /><b>Levelrail</b></a><br />
      <sub>Self-hosted deployment platform. Git push, HTTPS, logs, rollback.</sub>
    </td>
    <td align="center" width="33%">
      <a href="https://thesvg.org"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/thesvg/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/thesvg/light.svg" height="40" alt="theSVG"></picture><br /><b>theSVG</b></a><br />
      <sub>Open SVG brand library with logos, icons and flags.</sub>
    </td>
  </tr>
</table>
