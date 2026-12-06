# __APP_NAME__

A Next.js SaaS starter with [theAuth](https://theauth.dev) auth built in.

## What's included

- **Next.js 15** with App Router and TypeScript
- Sign up, sign in and sign out with email and password, using theAuth's own routes
- Sessions in an `HttpOnly`, `SameSite=Lax` cookie set by theAuth
- An agents page at `/agents` where a signed-in user lists and creates their own agents
- **__DB_DRIVER__** storage, with tables created and upgraded by theAuth

## Getting started

```bash
pnpm install
pnpm run dev
```

`.env` is written for you with a generated `THEAUTH_SECRET`. If you copied the files by hand, run `cp .env.example .env` and set `THEAUTH_SECRET` (32 characters or more) and `DATABASE_URL`.

Open [http://localhost:3000/sign-up](http://localhost:3000/sign-up), create an account, then create an agent. There is no schema step: theAuth creates its tables on the first request.

## Environment variables

| Variable | Required | Notes |
|---|---|---|
| `THEAUTH_SECRET` | Yes | At least 32 characters, used to sign sessions |
| `DATABASE_URL` | Yes | SQLite: `./theauth.db` · Postgres: connection string |
| `THEAUTH_URL` | Outside `next dev` | The public `https://` origin of the app |

The SQLite option is a real file (`better-sqlite3`), so data survives restarts. `pnpm run doctor` checks the setup.

## Routes

theAuth is mounted at `/api/auth`, and its own paths start with `/auth`, hence the doubled segment.

| Route | Who | What |
|---|---|---|
| `POST /api/auth/auth/email/sign-up` | anyone | `{ email, password, name? }` |
| `POST /api/auth/auth/email/sign-in` | anyone | `{ email, password }`, sets the session cookie |
| `GET /api/auth/auth/session` | signed in | the current user |
| `POST /api/auth/auth/sign-out` | signed in | revokes the session and clears the cookie |
| `GET /api/auth/agents` | signed in | your agents only |
| `POST /api/auth/agents` | signed in | `ownerId` must be your own user id |

Without a session the agent routes answer 401. With one, asking for another user's agents answers 403, and another user's agent id answers 404. The sign-up and sign-in answers also carry the session token in the body for non-browser clients. The pages here never read or store it.

## What users may grant

Any signed-in user can call `POST /api/auth/agents` directly, so the page is not the limit. `src/lib/permissions.ts` lists what a user may give an agent, and the `beforeAgentCreate` hook in `src/lib/theauth.ts` refuses anything else. Replace the sample `notes:*` read permission with your own resources.

## Known issues

- With `@glinr/theauth` 2.1.0, two refusals answer 500 instead of a clearer status: signing up with an address that already has an account (while verification is off), and a grant the `beforeAgentCreate` hook refuses. Nothing is created or changed in either case.
- `next dev` adds React debug data to server rendered pages, and that includes the cookies the page read, session cookie too. `next build` output does not. Do not expose a dev server to other people.

## Before production

`next build` and `next start` run, but theAuth refuses to start outside `next dev` until these are done:

1. Set `THEAUTH_URL` to the `https://` origin of the app.
2. Verify email addresses. `next dev` skips verification, so anyone can register any address there. Add the `emailVerification` config in `src/lib/theauth.ts` with a function that sends the email, and a page that posts the token to `POST /api/auth/auth/email/verify`. Do not log the token.

Also check:

- **Client IPs.** Without `trustedProxy` in `createTheAuth` and in `theAuthNextjs`, all visitors share the same rate limit buckets. Set it to match your proxy.
- **Password reset** is not wired. See the `passwordReset` config.

## Project structure

```
src/
  app/
    api/auth/[...theauth]/route.ts  : TheAuth HTTP handler
    auth-form.tsx                  : sign-in and sign-up form
    sign-in/, sign-up/             : pages using that form
    sign-out-button.tsx            : sign out
    agents/page.tsx                : your agents (server rendered, redirects when signed out)
    agents/create-agent-form.tsx   : create an agent
  lib/
    theauth.ts                      : singleton TheAuth instance
    session.ts                      : the signed-in user, from the session cookie
    permissions.ts                  : what users may grant their agents
    post-json.ts                    : browser POST helper
```

## Deploying

Any Node.js host works once the steps under "Before production" are done. Add the three variables in your host's settings. SQLite needs a persistent disk, so on serverless hosts such as Vercel use Postgres.

To use Postgres, scaffold with the Postgres option, or install `pg`, change the driver in `src/lib/theauth.ts` and set `DATABASE_URL`. Tables are created on the first request.
