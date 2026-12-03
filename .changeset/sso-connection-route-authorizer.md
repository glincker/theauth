---
"@glinr/theauth": minor
"@glinr/theauth-cli": minor
---

SSO connection routes can now be gated. Set `sso.authorizeConnectionRoutes` to refuse connection create, list and delete with a 403, or mount the new `sso.handleLoginRequest`, which serves only the SAML and OIDC login and callback routes. Without an authorizer `handleRequest` behaves as before and logs one warning, and `theauth doctor` reports `sso.connection_routes_open`.
