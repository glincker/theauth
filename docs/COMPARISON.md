# How theAuth compares

All sources were read on 2026-12-03. Products change, so follow the link before you decide. "Not verified" means we did not confirm it, not that it is missing.

The theAuth column describes `@glinr/theauth` 1.2.0, the version on npm that day, checked by installing it. See [what npm serves](NPM-STATUS.md). The package is MIT, runs inside your app and keeps data in your database.

## Better Auth

| Topic | Finding | Source |
|---|---|---|
| Runs as | Library, with a standalone self-hosted option | [comparison](https://www.better-auth.com/docs/comparison) |
| License | MIT | [license](https://github.com/better-auth/better-auth/blob/main/LICENSE.md) |
| Email and password, social | Yes | [email](https://www.better-auth.com/docs/authentication/email-password), [OAuth](https://www.better-auth.com/docs/concepts/oauth) |
| Passkeys, TOTP, organizations | Plugins | [passkey](https://www.better-auth.com/docs/plugins/passkey), [2FA](https://www.better-auth.com/docs/plugins/2fa), [organization](https://www.better-auth.com/docs/plugins/organization) |
| SAML, SCIM | Plugins; self-service SSO setup comes with paid Infrastructure | [SSO](https://www.better-auth.com/docs/plugins/sso), [SCIM](https://www.better-auth.com/docs/plugins/scim) |
| OAuth server, MCP | Plugins | [OAuth provider](https://www.better-auth.com/docs/plugins/oauth-provider), [MCP](https://www.better-auth.com/docs/plugins/mcp) |
| Agent identity | Plugin with delegated and autonomous agents, marked not yet stable | [agent auth](https://www.better-auth.com/docs/plugins/agent-auth) |
| Dashboard | Paid add-on | [infrastructure](https://www.better-auth.com/docs/infrastructure/introduction) |

Pick it when you want a TypeScript library with a plugin for most of the list above and an optional paid dashboard. Its email and password sign in is built in, which theAuth 1.2.0 on npm does not have.

## Auth.js

| Topic | Finding | Source |
|---|---|---|
| Maintenance | Maintained by the Better Auth team since September 2025, which recommends Better Auth for new projects unless there are specific feature gaps | [announcement](https://better-auth.com/blog/authjs-joins-better-auth) |
| Runs as, license | Library, ISC | [readme](https://github.com/nextauthjs/next-auth), [license](https://github.com/nextauthjs/next-auth/blob/main/LICENSE) |
| Email and password | Credentials provider; you write the verification | [credentials](https://authjs.dev/getting-started/authentication/credentials) |
| Social | Yes | [readme](https://github.com/nextauthjs/next-auth) |
| Passkeys | Experimental | [WebAuthn](https://authjs.dev/getting-started/authentication/webauthn) |
| SAML | Through the external BoxyHQ service | [provider](https://github.com/nextauthjs/next-auth/blob/main/docs/pages/getting-started/providers/boxyhq-saml.mdx) |
| TOTP, organizations, OAuth server, MCP, agent identity, SCIM, dashboard | Not verified | |

Pick it when you already run it, or you want social sign in with stateless sessions and no database.

## Clerk

| Topic | Finding | Source |
|---|---|---|
| Runs as | Hosted service with SDKs (the JavaScript SDKs are MIT) | [how it works](https://clerk.com/docs/guides/how-clerk-works/overview) |
| Passkeys, MFA | Paid plan for production | [pricing](https://clerk.com/pricing), [sign-in options](https://clerk.com/docs/guides/configure/auth-strategies/sign-up-sign-in-options) |
| SAML, SCIM | Pro or Business plan in production | [enterprise connections](https://clerk.com/docs/guides/configure/auth-strategies/enterprise-connections/overview), [directory sync](https://clerk.com/docs/guides/configure/auth-strategies/enterprise-connections/directory-sync) |
| OAuth server, MCP | Yes | [OAuth](https://clerk.com/docs/guides/configure/auth-strategies/oauth/single-sign-on), [agents](https://clerk.com/docs/guides/ai/agent-management) |
| Agents | Agent sessions act as a user; Agent Tasks is in beta | [agent tasks](https://clerk.com/docs/guides/ai/agent-tasks) |
| Dashboard | Yes | [dashboard](https://clerk.com/docs/guides/dashboard/overview) |

Pick it when you want someone else to run authentication, with a dashboard and prebuilt flows, and the plan prices fit.

## Auth0

| Topic | Finding | Source |
|---|---|---|
| Runs as | Hosted service | [overview](https://auth0.com/docs/get-started/auth0-overview) |
| Passkeys, social, organizations | Yes, with plan limits | [pricing](https://auth0.com/pricing) |
| SAML, SCIM | Yes; connection counts vary by plan | [SAML](https://auth0.com/docs/authenticate/protocols/saml), [inbound SCIM](https://auth0.com/docs/authenticate/protocols/scim/configure-inbound-scim) |
| MCP | Auth for MCP | [MCP](https://auth0.com/ai/docs/mcp/overview) |
| Agent identity | Agent as Principal, in Early Access, with delegated tokens | [agent as principal](https://auth0.com/docs/ai-agents-mcp/agent-as-principal) |
| Dashboard | Yes | [dashboard](https://auth0.com/docs/get-started/auth0-overview/dashboard) |

Pick it when you need a hosted enterprise identity service, including acting as a SAML identity provider.
