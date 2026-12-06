# Cloudflare Workers example

TheAuth running on Cloudflare Workers with D1 as the database. Zero cold start, global edge deployment.

## Run

```bash
pnpm install
pnpm dev
# Uses wrangler for local development
```

## Deploy

This folder depends on workspace packages (`workspace:*`), so it only installs inside the monorepo and a one-click deploy button would fail. To get a deployable copy, scaffold a standalone project with `npm create @glinr/theauth-app@latest` (0.6.1 or later) and pick the `cloudflare-workers` template, then set the secret with `wrangler secret put SESSION_SECRET` (copy `.dev.vars.example` to `.dev.vars` for local runs). Run `npm run db:migrate:local` before `npm run dev`. The template's install, bundling and D1 table fixes are in this repository, not in 0.6.0 (checked 2026-12-05).
