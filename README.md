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

Auth for your users and the AI agents acting for them, in your app and your database. Each agent gets its own token, scoped permissions, a delegation chain back to a person and an audit trail with an optional hash chain you can verify. MIT licensed.

[![npm](https://img.shields.io/npm/v/@glinr/theauth?label=npm)](https://www.npmjs.com/package/@glinr/theauth)
[![CI](https://github.com/glincker/theauth/actions/workflows/ci.yml/badge.svg)](https://github.com/glincker/theauth/actions/workflows/ci.yml)
[![CodeQL](https://github.com/glincker/theauth/actions/workflows/codeql.yml/badge.svg)](https://github.com/glincker/theauth/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/glincker/theauth/badge)](https://scorecard.dev/viewer/?uri=github.com/glincker/theauth)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

```bash
npm install @glinr/theauth
```

Then the [quickstart](#quickstart) below creates an agent and checks a permission in about 20 lines.

**Can I trust it?**

- Young project: first commit 2026-03-21, small team, no independent audit. SAML is experimental. Version rules are in [STABILITY.md](STABILITY.md), and per-package maturity and known limits are in [packages and status](docs/packages.mdx).
- An optional audit hash chain with signed checkpoints and receipts that the Go library can verify too ([audit receipts](https://docs.theauth.dev/audit-receipts)). The two libraries' chain formats are not interchangeable.
- An MCP OAuth 2.1 authorization server (`@glinr/theauth/mcp`) and adapters for Next.js, Hono, Express, Fastify, NestJS, Nuxt, SvelteKit, Astro, SolidStart and TanStack.
- Security reports: [SECURITY.md](SECURITY.md).

Using an AI assistant? `claude mcp add --transport http theauth-docs https://docs.theauth.dev/mcp`, or run `npx @glinr/theauth-cli mcp` for local docs and project tools.

[Quickstart](#quickstart) · [Docs](https://docs.theauth.dev) · [Go version](https://github.com/glincker/theauth-go) · [Compare](#how-it-compares)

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

`agent.token` is returned when the agent is created. Next: the [documentation](https://docs.theauth.dev) and [examples](examples). Both follow this repository, which can be ahead of npm between releases (see [Status](#status)).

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

Checked against the npm registry on 2026-12-05. Details: [what npm serves](docs/NPM-STATUS.md).

| Area | State |
|---|---|
| `@glinr/theauth` | 2.1.0 on npm |
| Framework adapters, email and gateway packages | Published and accept core 2.x. `@glinr/theauth-email` 5.0.0 needs core 2.1.0 or later |
| `@glinr/theauth-cli`, `@glinr/theauth-client`, `@glinr/theauth-mcp` | 1.4.0, 1.3.0 and 2.0.0 on npm |
| `@glinr/create-theauth-app` | 0.6.0 on npm crashes on start with a `SyntaxError`. Fixes for that and for the Next.js and Cloudflare Workers templates are in this repository and need the 0.6.1 release; until then install the packages directly |
| SAML | Experimental, no independent audit |
| Databases | SQLite is tested in CI. Postgres 17 and MySQL 8.4 contract suites run in [their own workflow](.github/workflows/db-matrix.yml). MySQL still needs `experimental: true`. D1 is tested against a stand-in binding, not a deployed database ([details](docs/packages.mdx)) |

Version rules are in [STABILITY.md](STABILITY.md).

## How it compares

| | theAuth 2.1.0 | Better Auth | Auth.js | Clerk | Auth0 |
|---|---|---|---|---|---|
| Runs as | Library | Library or self-hosted server | Library | Hosted service | Hosted service |
| Passkeys | Yes | Plugin | Experimental | Paid in production | Yes |
| SAML | Experimental | Plugin | Through BoxyHQ | Paid in production | Yes |
| OAuth server for MCP | Yes | Plugin | | Yes | Yes |
| Agent identity | Yes | Plugin, not yet stable | | Agents act as the user | Early access |
| Hosted dashboard | | Paid add-on | | Yes | Yes |

A blank cell means we did not verify it. Sources, retrieval dates and when each of the others is the better pick: [docs/COMPARISON.md](docs/COMPARISON.md). Also read [when not to use theAuth](docs/when-not-to-use.mdx).

## <img src=".github/readme/icons/shield.svg" width="24" height="24" alt=""> Trust and security

| Check it yourself | Where |
|---|---|
| Private vulnerability reporting, or support@glinr.com | [Security policy](SECURITY.md) |
| Tests, CodeQL, OSV scan, dependency review, Scorecard | [Workflows](.github/workflows) |
| 638 test files under `packages/` (counted 2026-12-05) | [packages](packages) |
| npm provenance attestation on `@glinr/theauth` 2.1.0 | [npm](https://www.npmjs.com/package/@glinr/theauth/v/2.1.0) |
| MIT license, governance and maintainers | [License](LICENSE), [Governance](GOVERNANCE.md), [Maintainers](MAINTAINERS.md) |

Know before you adopt: the first commit is dated 2026-03-21 and there has been no third party security audit.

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
