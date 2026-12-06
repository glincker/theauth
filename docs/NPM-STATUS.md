# What npm serves

Checked on 2026-12-05 with `npm view` and installs into empty directories with npm 10.9.7. Check `npm view <package> version` before you rely on something.

| Package | On npm |
|---|---|
| `@glinr/theauth` | 2.1.0 |
| `@glinr/theauth-client` | 1.3.0 |
| `@glinr/theauth-mcp` | 2.0.0 |
| `@glinr/theauth-cli` | 1.4.0 |
| `@glinr/theauth-email` | 5.0.0 |
| `@glinr/theauth-gateway` | 4.2.0 |
| `@glinr/theauth-react` | 0.9.0 |
| Framework adapters (Hono, Express, Next.js, Fastify, Nuxt, SvelteKit, Astro, NestJS, SolidStart, TanStack) | 6.1.0 |
| `@glinr/create-theauth-app` | 0.6.0 |
| `@glinr/theauth-agent-frameworks`, `@glinr/theauth-conformance`, `@glinr/theauth-visitor-signal` | Not published |

## Install checks

- `npm install @glinr/theauth @glinr/theauth-hono @glinr/theauth-email hono` installs core 2.1.0.
- The framework adapters and the gateway declare `@glinr/theauth` `>=0.7.1 <3.0.0` as a peer. The email package declares `>=2.1.0 <3.0.0`.
- `@glinr/theauth-cli` 1.4.0 installs, and `npx @glinr/theauth-cli mcp` starts a stdio MCP server.
- `npm create @glinr/theauth-app@latest` fails with `SyntaxError: Invalid or unexpected token` on 0.6.0 (Node 22): the built `bin.js` has two shebang lines. The fix is in the repository and needs the 0.6.1 release.
- Packed from the repository, the `next-saas` and `cloudflare-workers` templates are fixed too, which 0.6.0 does not have. Also needs the 0.6.1 release.
- `@glinr/theauth-react` 0.9.0 has no `"use client"` directive, so rendering `TheAuthProvider` from a Next.js server component fails with `createContext is not a function`. Wrap it in your own `"use client"` file, or wait for the patch release.
- The unscoped `create-theauth-app` is not on npm, so `npm create theauth-app` returns 404.
