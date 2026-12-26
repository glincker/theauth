---
"@glinr/theauth": major
"@glinr/theauth-email": minor
---

Tighter defaults for sign-in and tokens. Check these before upgrading.

- OAuth proxy: `code_challenge` is required and the app trades a one-time `code` at `POST /auth/oauth-proxy/token`. For installed apps that cannot be updated yet, `tokenDelivery: "redirect"` keeps tokens in the redirect URL and logs a warning, and updated apps can send `response_mode=code`.
- Stripe checkout endpoint: set `allowedPriceIds` (or `allowAnyPrice: true`). A caller's `trialDays` is ignored unless `allowClientTrialDays: true`.
- OTP and email OTP guesses are counted per address across codes. Email OTP: `attemptLimit` (`false` turns it off).
- TOTP codes are accepted once per time step (`allowCodeReuse: true` opts out) and each backup code once.
- API keys and OIDC grants stop working for banned or deactivated users. Ban and SCIM deactivation revoke OIDC refresh tokens, erasure deletes them.
- OIDC: scopes are limited to the client's (`enforceClientScopes: false` opts out) and access tokens need the `at+jwt` type (`acceptUntypedAccessTokens: true` accepts older ones).
- Email package: no session at sign-up until the address is verified (`sessionBeforeVerification: true` opts out), and banned users cannot sign in.
- Magic link and email OTP plugins run `databaseHooks` when they create users.
- Polar checkout endpoint: set `allowedProductIds` (or `allowAnyProduct: true`).
- Password reset emails are sent after the response. On serverless hosts set `waitUntil`.
- SCIM edits change `active` only when the request does, and unban clears a SCIM deactivation flag.
- `@glinr/theauth-email` needs `@glinr/theauth` 3.0.0 or later.
- Polar webhooks are processed once per delivery (409 while one is in progress). Outgoing webhooks add `x-theauth-signature-timestamped`, and `verifyWebhookSignature` takes an optional timestamp check.
- SCIM accepts `active` sent as text such as `"False"`, so those deprovision requests now take effect.
- Password reset waits for your send function unless you pass `waitUntil`. Pass it (Workers `ctx.waitUntil`) so response time does not reveal whether an address has an account.
