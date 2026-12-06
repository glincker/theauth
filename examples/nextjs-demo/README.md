# TheAuth Next.js Demo

A working demo of TheAuth auth and agent features built with Next.js App Router.

## Run

```bash
cd examples/nextjs-demo
pnpm install
pnpm dev
```

Open http://localhost:3002

## What it demonstrates

- Email and password sign up / sign in
- Email verification (check terminal for link)
- Agent creation with permissions
- Token display on create / rotate
- Authorization checks (allow/deny)
- Audit trail
- Token rotation
- Session management via `@glinr/theauth-react` hooks

## Structure

```
app/
  page.tsx                    # Sign in / sign up
  dashboard/page.tsx          # Authenticated dashboard
  auth/verify-email/page.tsx  # Email verification
  api/theauth/[...theauth]/   # All TheAuth API routes
lib/
  theauth.ts                   # Singleton TheAuth instance
```

## Notes

- SQLite database written to `theauth-demo.db` in the project root
- No `.env` required, everything runs out of the box
- Verification and password reset links print to the terminal in dev

## Deploy

This folder depends on workspace packages (`workspace:*`), so it only installs inside the monorepo and a one-click deploy button would fail. To get a deployable copy, scaffold a standalone project with `npm create @glinr/theauth-app@latest` (0.6.1 or later) and pick the `next-saas` template. The template's page errors are fixed in this repository, not in 0.6.0 (checked 2026-12-05); it has no sign-in screens.
