# @glinr/theauth-prisma

## 4.2.1

### Patch Changes

- ca021a0: Core 3.0.0. Adapters and plugins accept core 2.x and 3.x. The email and gateway packages need core 3.0.0 or later.

## 4.2.0

### Minor Changes

- 3b1bf09: Persistent sessions in the framework and storage adapters. Each framework adapter exports `refreshPageSession` for server rendered page gates, in the framework's own request and cookie types. `refreshFromRequest` now also returns the parsed cookies and the updated `Cookie` header, and `toWebRequest` takes `skipBody`. `multiSession.revokeOtherSessions` also ends remembered devices that have no live session.

  `@glinr/theauth-nextjs-auth` takes a `persistent` option for a theAuth backend: it carries the remember cookie through sign-in, refreshes from the middleware page gate and `createRefreshRouteHandler`, and forwards it on sign-out. Nothing changes without the option.

  The Prisma adapter has `TheAuthSessionFamily` and `TheAuthSessionFamilyToken` models matching migration 0016, with typed methods for them. Copy the models, migrate and regenerate the client to use them. Downgrading: older versions ignore both tables, so they can stay; drop `theauth_session_family_tokens` before `theauth_session_families` if you remove them, which signs remembered devices out.

  SQL Server: `applyMssqlSchema` creates the two tables on its next run. It never alters existing tables, and none are altered here.

## 4.1.0

### Minor Changes

- 746da30: Quorum approvals follow-ups. The Prisma adapter gains `requiredApprovals` on `TheAuthApprovalRequest`, a `TheAuthApprovalVote` model and `castApprovalVote` / `listApprovalVotes`, with the same single vote guarantee as core (composite primary key plus one conditional `updateMany`). A new `theauth approvals` command (list, show, approve, deny, request with `--required-approvals`) drives the admin API. The Python and Go clients send `requiredApprovals` and read `requiredApprovals`, `approvalsReceived` and `approvers`. Fixed: when concurrent votes pushed the count past the quorum, the completing call reported every counted approver and recorded itself as the responder. It now reports the first `requiredApprovals` approvers.

### Patch Changes

- 96ae5ef: Widen the `@glinr/theauth` peer range from `<2.0.0` to `<3.0.0` so these packages install next to core 2.x without a peer warning.
- 8bff5af: The reference `schema.prisma` declares the hot path indexes from core migration 0014 (agent token hash, agent owner and status, delegation chain lookups, rate limit lookup, pending approvals, permissions by agent), with the same names as the SQL migration.

## 4.0.0

### Minor Changes

- 0fa5b1e: Remove the legacy KavachOS naming. The deprecated `Kavach*` and `createKavach` exports are gone: use `TheAuth*` and `createTheAuth`. Environment variables are now `THEAUTH_*`, webhook headers `X-TheAuth-*`, cookies and the default API route use `theauth`, and database tables are `theauth_*` (existing `kavach_*` tables are renamed in place by `createTables`, no data is lost). `Auth*` aliases remain deprecated.

### Patch Changes

- Updated dependencies [960fe89]
- Updated dependencies [dfd31f9]
- Updated dependencies [5e53bdb]
- Updated dependencies [0fa5b1e]
- Updated dependencies [9861742]
  - @glinr/theauth@0.6.0

## 3.0.3

### Patch Changes

- Updated dependencies
  - @glinr/theauth@0.5.0

## 3.0.2

### Patch Changes

- Updated dependencies
  - theauth@0.4.2

## 3.0.1

### Patch Changes

- Updated dependencies
  - theauth@0.4.1

## 3.0.0

### Patch Changes

- Updated dependencies
  - theauth@0.4.0

## 2.0.0

### Patch Changes

- Updated dependencies
  - theauth@0.3.0

## 1.0.0

### Major Changes

- 94804ec: Launch wave B: explicit major alignment for adapters/plugins after core moves to the 0.1 line.

  Why major:

  - These packages are pre-1.0 and depend on core package version semantics.
  - Core 0.0.x -> 0.1.x is treated as breaking for dependent package versioning.

  Operator notes:

  - Publish this wave separately from the core/client 0.1.0 wave.
  - Keep `@glinr/theauth-dashboard` on its independent track.

### Patch Changes

- Updated dependencies [94804ec]
  - theauth@0.1.0
