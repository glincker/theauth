# Persistent sessions example

"Keep me signed in" with `auth.session.persistent`, run in one process against the real HTTP handler and an in-memory SQLite database. No server, no network and no configuration needed.

## Run

From the repository root:

```bash
pnpm install
pnpm --filter @glinr/theauth build
pnpm --filter @glinr/theauth-example-persistent-sessions start
```

The script makes random secrets for each run. Set `THEAUTH_SESSION_SECRET` and `THEAUTH_REMEMBER_SECRET` to use your own.

## What it does

1. Signs a user up, then signs in with `remember: true` and receives the session and remember cookies.
2. Drops the session cookie. `GET /auth/session` answers 401 with code `session_expired`.
3. Calls `POST /auth/session/refresh`, which returns a new session and a rotated remember token.
4. Replays the previous token from a second client inside the grace window and gets identical cookies.
5. Lists the remembered devices, signs the current one out and shows that its token no longer works.

Each step prints `ok`. The script exits with an error at the first step that behaves differently.

See the [persistent sessions guide](https://docs.theauth.dev/persistent-sessions).
