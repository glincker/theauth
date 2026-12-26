# shellcheck shell=bash disable=SC2034
# Paths that never auto-merge: the auth and crypto surface.
AUTH_RE='^packages/core/src/|^packages/(adapters|mcp|auth|gateway)/'
AUTH_SKIP_RE='(^|/)README\.md$|^packages/core/src/i18n/'
MANIFEST_RE='(^|/)(package\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml)$'
# Paths whose PRs need these checks to have succeeded (not skipped) before auto-merge is armed.
# Keep in step with the `changes` filter in ci.yml.
CODE_RE='^(packages|examples|sdks|scripts)/|^(package\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|turbo\.json|biome\.json)$'
REQUIRE_SUCCESS='ci
examples'
# Dependabot bumps of these are held for review, by name and by any added or removed line.
SENSITIVE_RE='^jose$|jsonwebtoken|jwt|crypto|webauthn|@oslojs/|@noble/|@peculiar/|argon2|bcrypt|otp|saml|xml|cbor|openid-client|oauth'
SENSITIVE_LINE_RE='(^|[^A-Za-z0-9_-])jose([^A-Za-z0-9_-]|$)|jsonwebtoken|jwt|crypto|webauthn|@oslojs/|@noble/|@peculiar/|argon2|bcrypt|otp|saml|xml|cbor|openid-client|oauth'
# Release and build tooling shapes what gets published.
TOOLING_RE='^(@changesets/.*|turbo|tsup|tsx|esbuild|typescript|vite)$'
TOOLING_LINE_RE='(^|[^A-Za-z0-9_@.-])(turbo|tsup|tsx|esbuild|typescript|vite)([^A-Za-z0-9_./-]|$)|@changesets/|@esbuild/'
ZERO_MINOR_IS_MAJOR=true
