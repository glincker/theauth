# Persistent sessions conformance suite

Language neutral scenarios that every theauth implementation of persistent sessions must pass.
The Go module and the TypeScript SDK run the same files.

The canonical copy lives here, in the Go repository. The SDK keeps a byte identical copy under
`packages/core/tests/conformance/persistent-sessions/`. `manifest.json` lists the SHA-256 of every
scenario and a `suiteDigest` over that list. Each implementation's test checks the files against
the manifest and the digest against a constant pinned in the test, so an edit in one repository
fails until the manifest, the pinned digest and the other copy are updated together. In the SDK,
`node scripts/sync-conformance.mjs --check <path to this folder>` compares the two copies.

## Format

A scenario is one JSON object:

```json
{
  "name": "rotate",
  "description": "what it proves",
  "config": { "sessionTtl": 3600, "idleTimeout": 2592000, "absoluteLifetime": 7776000, "grace": 30 },
  "steps": [ { "op": "user", "name": "alice" } ]
}
```

All durations are whole seconds. The harness starts a fake clock at the current time and moves it
only with `advance`. `config` keys not listed take the defaults above. Optional keys:
`maxSessions` (concurrent session cap, evict oldest), `accountState` (enable disable and must change
password), `totp` (enable TOTP).

Tokens are stored under the name given in `save`. A later step names a saved result to present its
remember token (`remember`) or its session token (`session`).

### Steps

| op | fields | meaning |
| --- | --- | --- |
| `user` | `name` | create a user with a password |
| `signin` | `user`, `method`, `remember`, `save`, `expect` | sign in through `method` (see below). `expect.family` is whether a remember token was issued; `expect.method` the recorded method |
| `advance` | `seconds` | move the clock forward |
| `refresh` | `remember`, `session` (optional), `instance` (optional), `save` (optional), `expect` | present a remember token. Without `save` the response is dropped, like a lost response |
| `refresh_parallel` | `remember`, `count`, `save`, `expect` | `count` concurrent refreshes with the same token |
| `authenticate` | `session`, `expect.ok` | use a session for an authenticated request |
| `step_up` | `session` | elevate a session with a password step-up |
| `expect_session` | `session`, `elevated`, `freshAuthFrom` | check a session: not elevated, and its last authentication time equals the sign-in of the named result |
| `expect_family` | `of`, `revoked`, `generation` | check the family behind a saved result |
| `revoke` | `path`, `target`, `keep` (optional) | run a revocation path against the device of `target`, from the device `keep` where the path needs a caller |
| `check_hook` | `decision` | set the refresh veto hook: `allow`, `deny`, `revoke` or `error` |
| `limits_hook` | `user`, `idleTimeout`, `absoluteLifetime` | shorten limits for one user |
| `instance` | `name` | start another server instance on the same store and secret |
| `restart` | `instance` | replace an instance with a fresh one on the same store |
| `list` | `user`, `as`, `expect.count`, `expect.dormant` | list the user's devices from the session of `as` |
| `rename`, `forget`, `revoke_device` | `actor`, `target`, `expect.code` | device management as the user behind `actor` on the device of `target`. `not_found` for a foreign device |
| `expect_hashes_only` | | no remember or session token issued so far appears in plaintext in storage |

### Sign-in methods

`password`, `signup`, `mfa` (password then TOTP), `passkey`, `magic_link`, `email_code`, `oauth`,
`login_approval`. An implementation that has no such path declares it in its harness skip list
with a reason; the harness fails when a scenario uses a method or revocation path that is neither
supported nor declared.

### Revocation paths

`logout`, `revoke_one`, `revoke_others`, `revoke_all`, `password_change`, `password_reset`,
`mfa_reset`, `account_recovery`, `disable`, `delete`, `scim_deprovision`, `admin_revoke`,
`cap_eviction`, `policy_refusal`, and `enable` (lifts a disable; it must not bring a device back).

A path that revokes explicitly must revoke the family at once. Cap eviction may be detected on the
next refresh, so scenarios check it after a refresh.

### Refresh expectations

`{"ok": true, "generation": n, "rotated": true|false, "sameAs": "name"}` or
`{"ok": false, "code": "remember_invalid|remember_expired|remember_reused|refresh_denied|refresh_unavailable"}`.
`sameAs` asserts byte identical session and remember cookies, including expiry, with an earlier
result. `generation` is the family generation after the step; the sign-in is generation 0.
