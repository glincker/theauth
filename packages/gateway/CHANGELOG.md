# @glinr/theauth-gateway

## 4.0.3

### Patch Changes

- c8fd7e5: Republished so the `@glinr/theauth` peer range on npm accepts core 1.x. The versions published before declare ranges that exclude it. No code changes.

## 4.0.2

### Patch Changes

- 1fa2338: Resolve the client IP through the trusted proxy helper.
- 1fa2338: Expose trustedProxy in the gateway config file and CLI.

## 4.0.1

### Patch Changes

- 8997cae: Package metadata: add `engines` (Node 20+) and npm provenance to `publishConfig`, refresh the CLI description and keywords, and document MCP client setup in the gateway README.

## 4.0.0

### Minor Changes

- 0fa5b1e: Remove the legacy KavachOS naming. The deprecated `Kavach*` and `createKavach` exports are gone: use `TheAuth*` and `createTheAuth`. Environment variables are now `THEAUTH_*`, webhook headers `X-TheAuth-*`, cookies and the default API route use `theauth`, and database tables are `theauth_*` (existing `kavach_*` tables are renamed in place by `createTables`, no data is lost). `Auth*` aliases remain deprecated.

### Patch Changes

- c2b5daf: The gateway CLI now enables agents when it creates its TheAuth instance, so a fresh database gets the agent, audit and related tables at startup and the first agent call no longer fails with "no such table". The legacy table rename step in core is unchanged.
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
