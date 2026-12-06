# @glinr/create-theauth-app

[![npm](https://img.shields.io/npm/v/@glinr/create-theauth-app?style=flat&colorA=000000&colorB=000000&label=npm)](https://www.npmjs.com/package/@glinr/create-theauth-app) [![downloads](https://img.shields.io/npm/dm/@glinr/create-theauth-app?style=flat&colorA=000000&colorB=000000&label=downloads)](https://www.npmjs.com/package/@glinr/create-theauth-app) [![docs](https://img.shields.io/badge/docs-docs.theauth.dev-000000?style=flat)](https://docs.theauth.dev/quickstart) [![license](https://img.shields.io/badge/license-MIT-000000?style=flat)](https://github.com/glincker/theauth/blob/main/LICENSE)

[npm](https://www.npmjs.com/package/@glinr/create-theauth-app) · [Source](https://github.com/glincker/theauth/tree/main/packages/create-theauth-app) · [Docs](https://docs.theauth.dev/quickstart) · [All packages](https://github.com/glincker/theauth#packages)

Scaffold a theAuth app in one command. Use version 0.6.1 or later: 0.6.0 crashes on start with `SyntaxError: Invalid or unexpected token`.

```bash
npm create @glinr/theauth-app@latest
# or
pnpm create @glinr/theauth-app@latest
# or
bunx @glinr/create-theauth-app@latest
```

The unscoped name `theauth-app` is not on npm, so keep the `@glinr/` scope.

The CLI asks for a project directory, a template, a package manager and, except for Cloudflare Workers, a database driver. It writes the project with generated secrets in `.env` (or `.dev.vars`) and prints the next commands. It does not install dependencies.

## Templates

State of version 0.6.1, checked on 2026-12-05 with a packed build of this repository and npm 10.9.7. The `next-saas` and `cloudflare-workers` fixes are not in 0.6.0.

| Template | Stack | State |
| --- | --- | --- |
| `hono-mcp` | Hono server, MCP OAuth 2.1 | Installs, typechecks and starts |
| `next-saas` | Next.js App Router, theAuth | Installs, typechecks and builds. Under `next dev`: sign up, sign in, sign out, and listing and creating your own agents. Production needs email verification and `THEAUTH_URL` first, see the template README |
| `cloudflare-workers` | Hono on Workers, D1 | Installs, typechecks, passes `wrangler deploy --dry-run`, and creates and lists agents under `wrangler dev` with a local D1. Not tried on a deployed Worker |
| `expo-mobile` | Expo Router, React Native | Coming soon |

## Database drivers

- `better-sqlite3` (default): local SQLite file, survives restarts (native build)
- `pg`: Postgres (you provide the connection string)

## Next steps

For the `hono-mcp` template:

```bash
cd my-theauth-app
npm install
npm run dev
```

The server listens on port 3001 and creates the auth tables on first boot. `npm run doctor` checks the setup.

`next-saas` uses the same three commands, listens on port 3000 and creates the tables on the first request to `/api/auth`.

For `cloudflare-workers`, create the local D1 tables before the first run:

```bash
cd my-theauth-app
npm install
npm run db:migrate:local
npm run dev
```

## Links

- theAuth repo: <https://github.com/glincker/theauth>
- Docs: <https://docs.theauth.dev>

## Community

[![Discord](https://img.shields.io/discord/829168897080557579?style=flat-square&logo=discord&logoColor=white&label=discord&color=5865F2)](https://discord.gg/Ar5pcaZB99)

Questions and help in the `#theauth` forum on the [GLINR Discord](https://discord.gg/Ar5pcaZB99).

## License

MIT

<!-- theauth:links -->
## Learn more

- [Quickstart](https://docs.theauth.dev/quickstart)
- [CLI tools](https://docs.theauth.dev/cli-tools)
- [All packages](https://github.com/glincker/theauth#packages)
- [GitHub Discussions](https://github.com/glincker/theauth/discussions) for questions
- [Report a security issue](https://github.com/glincker/theauth/blob/main/SECURITY.md)
