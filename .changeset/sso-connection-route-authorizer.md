---
"@glinr/theauth": minor
---

SSO connection routes can be gated with `sso.authorizeConnectionRoutes`, or left out entirely by mounting the new `sso.handleLoginRequest`, which serves only the SAML and OIDC login and callback routes.
