# Releasing

Releases are automatic. You write changesets and merge your own PR.

1. **Add a changeset** with every user-facing change: `pnpm changeset`, pick the packages and the bump, and write the entry as a plain sentence. This text becomes the release notes.
2. **Merge your PR.** The `version-packages` workflow opens or updates a PR titled `chore: version packages` that applies all pending changesets (versions and CHANGELOG files).
3. **The version PR merges itself** once the required checks pass. `publish.yml` publishes every package whose version differs from npm. When it succeeds, `release.yml` tags `v<core version>` and creates the GitHub release with notes built by `scripts/release-notes.mjs`: highlights from the core changelog, an upgrade note for major bumps, a table of packages with npm and changelog links, install commands and a compare link. It then syncs the monthly release discussion.

To rebuild or fix a release, run the `Release` workflow manually with the tag. To preview notes locally: `node scripts/release-notes.mjs v0.6.0 --prev v0.5.0`.

Tags are created by `release.yml`, not by hand. The core version (`@glinr/theauth`) names the release; adapters and other packages are listed in its table with their own versions.

## Trusted publishing

`publish.yml` publishes over OIDC with provenance, so no npm token is stored. Run `scripts/setup-trusted-publishing.sh` once, and again after adding a package. It creates the `npm` GitHub environment (limited to `main` and `release/*`) and registers the trusted publisher on npm for each package. A package that npm has never seen is skipped by the workflow until someone publishes it once by hand.
