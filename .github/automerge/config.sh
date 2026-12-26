# shellcheck shell=bash disable=SC2034
# Paths that never auto-merge: the auth and crypto surface.
AUTH_RE='^packages/core/src/(auth|authorize|crypto|session|mcp|delegation|permission|policy|policies|policy-shrink|approval|tenant|vault|device|redirect|did|vc|trust|a2a|webhook|webhooks|admin-api|db|migrate)(/|\.tsx?$)|^packages/(auth|gateway)/'
AUTH_SKIP_RE='^$'
MANIFEST_RE='(^|/)(package\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml)$'
# Dependabot bumps of these are held for review.
SENSITIVE_RE='^jose$|jsonwebtoken|jwt|crypto|webauthn|@oslojs/|@noble/|@peculiar/|argon2|bcrypt|otp|saml|xml|cbor|openid-client|oauth'
ZERO_MINOR_IS_MAJOR=true
