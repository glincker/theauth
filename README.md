<p align="center">
  <a href="https://github.com/glincker/theauth"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/switch-typescript-dark.svg"><img src=".github/readme/switch-typescript-light.svg" alt="theAuth for TypeScript (this repository)" height="40"></picture></a>
  <a href="https://github.com/glincker/theauth-go"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/switch-go-dark.svg"><img src=".github/readme/switch-go-light.svg" alt="theAuth for Go" height="40"></picture></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/readme/banner-dark.svg">
    <img src=".github/readme/banner-light.svg" alt="theAuth, a TypeScript auth library for people and AI agents: agent identity, delegation, audit, MCP OAuth 2.1, passkeys and SSO" width="880">
  </picture>
</p>

# theAuth

Self-hosted auth for people and AI agents.

Per-agent tokens, scoped permissions, delegation and an audit trail, in your app and database. MIT licensed.

[![npm](https://img.shields.io/npm/v/@glinr/theauth?label=npm)](https://www.npmjs.com/package/@glinr/theauth)
[![npm downloads](https://img.shields.io/npm/dm/@glinr/theauth?label=downloads)](https://www.npmjs.com/package/@glinr/theauth)
[![Context7](https://img.shields.io/badge/Context7-indexed-047857)](https://context7.com/glincker/theauth)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-listed-4f46e5)](https://registry.modelcontextprotocol.io/v0.1/servers?search=theauth)
[![Go library](https://img.shields.io/badge/Go-theauth--go-00ADD8)](https://github.com/glincker/theauth-go)
[![CI](https://github.com/glincker/theauth/actions/workflows/ci.yml/badge.svg)](https://github.com/glincker/theauth/actions/workflows/ci.yml)
[![CodeQL](https://github.com/glincker/theauth/actions/workflows/codeql.yml/badge.svg)](https://github.com/glincker/theauth/actions/workflows/codeql.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18808/badge)](https://www.bestpractices.dev/projects/18808)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/glincker/theauth/badge)](https://scorecard.dev/viewer/?uri=github.com/glincker/theauth)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

[Quickstart](#quickstart) · [Docs](https://docs.theauth.dev) · [Examples](examples) · [Security](SECURITY.md) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## Install

```bash
npm install @glinr/theauth
```

## Why teams rely on it

- `@glinr/theauth` is published to npm with a [provenance attestation](https://www.npmjs.com/package/@glinr/theauth).
- An optional audit hash chain with signed checkpoints and receipts that the Go library can verify too ([audit receipts](https://docs.theauth.dev/audit-receipts)). The two libraries' chain formats are not interchangeable.
- Build, lint, typecheck and tests run in CI, along with CodeQL and an OSV dependency scan ([workflows](.github/workflows)).
- An MCP OAuth 2.1 authorization server (`@glinr/theauth/mcp`) and adapters for Next.js, Hono, Express, Fastify, NestJS, Nuxt, SvelteKit, Astro, SolidStart and TanStack.
- MIT licensed, with private vulnerability reporting through [SECURITY.md](SECURITY.md). Version rules are in [STABILITY.md](STABILITY.md).

## Set up with your AI assistant

<p>
  <a href="docs/ai-assistants.mdx" title="Claude Code"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@main/public/icons/claude-code/default.svg" height="28" alt="Claude Code"></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.mdx" title="Codex"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@main/public/icons/codex/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@main/public/icons/codex/light.svg" height="28" alt="Codex"></picture></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.mdx" title="Cursor"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@main/public/icons/cursor/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@main/public/icons/cursor/light.svg" height="28" alt="Cursor"></picture></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.mdx" title="VS Code"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@main/public/icons/visual-studio-code/default.svg" height="28" alt="VS Code"></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.mdx"><b>Antigravity</b></a>&nbsp;&nbsp;&nbsp;
  <a href="docs/ai-assistants.mdx" title="Gemini CLI"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@main/public/icons/gemini-cli/default.svg" height="28" alt="Gemini CLI"></a>&nbsp;&nbsp;&nbsp;
</p>

Agents can read [AGENTS.md](AGENTS.md), [llms.txt](llms.txt) and the [integration skill](skills/theauth/SKILL.md). The MCP server is in the [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=theauth) as `io.github.glincker/theauth-mcp`.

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

Or paste this into any assistant:

```text
Add theAuth (@glinr/theauth) to this app.
Read https://docs.theauth.dev/llms.txt first.
Use only APIs in the version published on npm and check them against its types.
Add sign-in and one protected route. Run the app, then check that
the route returns 401 without a session and 200 after signing in.
```

To write MCP config and rule files for Claude Code, Cursor and VS Code: `npx @glinr/theauth-cli init --agent`.

If it saved you from writing auth by hand, a star helps others find it.

## Quickstart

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

## What it solves

| Your problem | What theAuth does |
|---|---|
| Agents share one API key with full access | Gives each agent its own token and a list of allowed actions and resources |
| A sub-agent needs part of its parent's access | Delegates a subset with an expiry; revoking the parent cuts it off |
| You cannot tell what an agent did | Writes an audit row for each authorization, with an optional hash chain |
| Some actions need a person to say yes | A permission can require approval before it passes |
| MCP clients expect OAuth 2.1 | Ships MCP authorization server functions in `@glinr/theauth/mcp` |

## Features

These areas ship in `@glinr/theauth` on npm.

| | Area | What you get |
|:-:|---|---|
| <img src=".github/readme/icons/agent.svg" width="24" height="24" alt=""> | **Agents** | Agent tokens, rotation, revocation, permissions with constraints, delegation, approvals, budget policies |
| <img src=".github/readme/icons/observe.svg" width="24" height="24" alt=""> | **Audit** | Query and export, optional tamper-evident chain with verification |
| <img src=".github/readme/icons/server.svg" width="24" height="24" alt=""> | **MCP and OAuth** | MCP authorization server, token exchange, DPoP proof checks, client ID metadata documents |
| <img src=".github/readme/icons/signin.svg" width="24" height="24" alt=""> | **Sign-in** | Email and password, magic links, email codes, phone, username, 48 OAuth providers and presets |
| <img src=".github/readme/icons/passkey.svg" width="24" height="24" alt=""> | **Passkeys and MFA** | WebAuthn passkeys and TOTP |
| <img src=".github/readme/icons/enterprise.svg" width="24" height="24" alt=""> | **Teams and SSO** | Organizations, admin, API keys, OIDC SSO, SCIM, SAML (experimental) |
| <img src=".github/readme/icons/storage.svg" width="24" height="24" alt=""> | **Storage** | SQLite, Postgres and libSQL through Drizzle, Cloudflare D1 binding |
| <img src=".github/readme/icons/terminal.svg" width="24" height="24" alt=""> | **Moving in** | User import and lazy password migration in `@glinr/theauth/migrate` |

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

| | theAuth | Better Auth | Auth.js | Clerk | Auth0 |
|---|---|---|---|---|---|
| Runs as | Library | Library or self-hosted server | Library | Hosted service | Hosted service |
| Passkeys | Yes | Plugin | Experimental | Paid in production | Yes |
| SAML | Experimental | Plugin | Through BoxyHQ | Paid in production | Yes |
| OAuth server for MCP | Yes | Plugin | | Yes | Yes |
| Agent identity | Yes | Plugin, not yet stable | | Agents act as the user | Early access |
| Hosted dashboard | | Paid add-on | | Yes | Yes |

A blank cell means we did not verify it. Sources, retrieval dates and when each of the others is the better pick: [docs/COMPARISON.md](docs/COMPARISON.md). See also [Choosing theAuth](docs/when-not-to-use.mdx).

## <img src=".github/readme/icons/shield.svg" width="24" height="24" alt=""> Trust and security

| Check it yourself | Where |
|---|---|
| Private vulnerability reporting, or support@glinr.com | [Security policy](SECURITY.md) |
| Tests, CodeQL, OSV scan, dependency review, Scorecard | [Workflows](.github/workflows) |
| Tests for every package | [packages](packages) |
| npm provenance attestation on `@glinr/theauth` | [npm](https://www.npmjs.com/package/@glinr/theauth) |
| MIT license, governance and maintainers | [License](LICENSE), [Governance](GOVERNANCE.md), [Maintainers](MAINTAINERS.md) |

## Contribute

- **Ask or report** in [Discussions](https://github.com/glincker/theauth/discussions), [issues](https://github.com/glincker/theauth/issues) or the [GLINR Discord](https://discord.gg/Ar5pcaZB99).
- **Contribute** with [CONTRIBUTING](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).

Formerly kavachOS: see the [rename map](RENAME-MAP.md). The Go library is [glincker/theauth-go](https://github.com/glincker/theauth-go).

## Made by

<p align="center"><sub>Built by <a href="https://glincker.com">GLINCKER</a>, a <a href="https://glinr.com">GLINR STUDIOS</a> company. More from the team:</sub></p>

<table align="center">
  <tr>
    <td align="center" width="33%">
      <a href="https://glinr.com"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/glinr-studios-dark.svg"><img src=".github/readme/glinr-studios-light.svg" alt="GLINR Studios" height="30"></picture></a><br />
      <sub>Open source from the team behind theAuth</sub>
    </td>
    <td align="center" width="33%">
      <a href="https://levelrail.com"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@main/public/icons/levelrail/default.svg" height="40" alt="" /><br /><b>Levelrail</b></a><br />
      <sub>Self-hosted deployment platform. Git push, HTTPS, logs, rollback.</sub>
    </td>
    <td align="center" width="33%">
      <a href="https://thesvg.org"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@main/public/icons/thesvg/default.svg" height="40" alt=""><br /><b>theSVG</b></a><br />
      <sub>Open SVG brand library with logos, icons and flags.</sub>
    </td>
  </tr>
</table>
