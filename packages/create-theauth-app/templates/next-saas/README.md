# __APP_NAME__

A Next.js SaaS starter with [theAuth](https://theauth.dev) auth built in.

## What's included

- **Next.js 15** with App Router and TypeScript
- **theAuth** for agent identity, session management, and auth
- **__DB_DRIVER__** storage, with tables created and upgraded by theAuth
- The theAuth handler mounted at `/api/auth/[...theauth]`
- An agents page at `/agents`
- Not wired yet: the sign-in and sign-out links return 404 and the agents list stays empty

## Getting started

```bash
cp .env.example .env
# Edit .env: set THEAUTH_SECRET and DATABASE_URL

pnpm install
pnpm run dev
```

Open [http://localhost:3000](http://localhost:3000). There is no schema step: theAuth creates its tables on the first request to `/api/auth`.

## Environment variables

| Variable | Required | Notes |
|---|---|---|
| `THEAUTH_SECRET` | Yes | Long random string, used to sign sessions |
| `DATABASE_URL` | Yes | SQLite: `./theauth.db` · Postgres: connection string |

The SQLite option is a real file (`better-sqlite3`), so data survives restarts. `pnpm run doctor` checks the setup.

## Project structure

```
src/
  app/
    api/auth/[...theauth]/route.ts  : TheAuth HTTP handler
    agents/page.tsx                : agent list UI
    layout.tsx                     : root layout
    providers.tsx                  : client wrapper around TheAuthProvider
    page.tsx                       : home / landing
  lib/
    theauth.ts                      : singleton TheAuth instance
```

## Optional: sign-in UI

The template ships without sign-in screens. If you want them, copy the components into `src/components/theauth` as source you own:

```bash
npx @glinr/theauth-cli add sign-in sign-up
```

Then render `SignIn` from `src/components/theauth/sign-in` inside the `TheAuthProvider` already set up in `providers.tsx`. Skip this if you bring your own UI.

## Deploying

Any Node.js host works. For Vercel, add `THEAUTH_SECRET` and `DATABASE_URL` in project settings, then push.

To use Postgres, scaffold with the Postgres option, or install `pg`, change the driver in `src/lib/theauth.ts` and set `DATABASE_URL`. Tables are created on the first request.
