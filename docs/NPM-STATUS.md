# What npm serves

Checked on 2026-12-03 with `npm view` and installs into empty directories with npm 10.9.7. The repository is ahead of the registry, so check `npm view <package> version` before you rely on something.

| Package | On npm | In this repository |
|---|---|---|
| `@glinr/theauth` | 1.2.0 | 2.0.0 |
| `@glinr/theauth-client` | 1.1.1 | 1.2.0 |
| `@glinr/theauth-mcp` | 1.1.1 | 2.0.0 |
| `@glinr/theauth-cli` | 1.2.0 | 1.3.0 |
| `@glinr/theauth-email` | 4.1.0 | 4.1.1 |
| `@glinr/theauth-gateway` | 4.0.2 | 4.2.0 |
| `@glinr/theauth-react` | 0.7.1 | 0.8.0 |
| Framework adapters (Hono, Express, Next.js, Fastify, Nuxt, SvelteKit, Astro, NestJS, SolidStart, TanStack) | 5.1.0 | see each `package.json` |

## Compatibility with core 1.2.0

- The published framework adapters and the gateway declare `@glinr/theauth` `>=0.7.1 <1.0.0` as a peer. The email package declares `>=0.6.0 <1.0.0`.
- `npm install @glinr/theauth @glinr/theauth-hono hono` finishes without an error and installs core 0.8.0, not 1.2.0. The same happens with `@glinr/theauth-email`. Check `npm ls @glinr/theauth` after installing.
- `@glinr/theauth-cli` 1.2.0 fails to install with `Unsupported URL Type "workspace:"`.

## Not in core 1.2.0

Built-in email and password, `auth.user` and the `@glinr/theauth/http` handler exist in the repository only. The [core changelog](../packages/core/CHANGELOG.md) lists the rest of 2.0.0. The pages at docs.theauth.dev describe the repository.
