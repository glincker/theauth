<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <b>简体中文</b> · <a href="README.ja.md" hreflang="ja">日本語</a> · <a href="README.es.md" hreflang="es">Español</a> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="../../.github/readme/hero-narrow-dark.svg">
    <source media="(max-width: 600px)" srcset="../../.github/readme/hero-narrow-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/hero-dark.svg">
    <img src="../../.github/readme/hero-light.svg" alt="theAuth. Your users. Their AI. Your rules." width="880">
  </picture>
</p>

# theAuth:面向用户与 AI 代理的 TypeScript 身份认证库

**你的用户。他们的 AI。你的规则。** 让人登录你的应用,并由你决定他们的 AI 代理能做什么。

theAuth 是运行在你自己应用和数据库中的自托管认证与授权库:为用户提供登录,为 AI 代理提供有范围、可撤销、可审计的访问权限。MIT 许可。

> [!NOTE]
> 本页是英文 README 的简短译本,如有差异以英文版为准。

## 快速开始

```bash
npm install @glinr/theauth
```

```javascript
import { createTheAuth, users } from "@glinr/theauth";

const auth = await createTheAuth({ database: { provider: "sqlite", url: ":memory:" }, agents: { enabled: true } });
await auth.db.insert(users).values({ id: "u1", email: "me@example.com", name: "Me", createdAt: new Date(), updatedAt: new Date() });

const permissions = [{ resource: "mcp:github:*", actions: ["read"] }];
const agent = await auth.agent.create({ ownerId: "u1", name: "reader", type: "autonomous", permissions });
const can = async (action) => (await auth.authorize(agent.id, { action, resource: "mcp:github:repos" })).allowed;

console.log(await can("read"), await can("write")); // true false
```

## 主要功能

- 代理令牌、权限、委派与审批
- 审计日志,可选防篡改链
- MCP OAuth 2.1 授权服务器
- 邮箱密码、魔法链接、通行密钥、TOTP 与 40 多个 OAuth 提供商
- 组织、API 密钥、OIDC SSO、SCIM、SAML(实验性)

## 支持的提供商和框架

<details open>
<summary><b>Social sign-in</b></summary>

<table>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/google"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/google/default.svg" alt="Google" width="28" height="28"><br><sub>Google</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/github"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/github/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/github/default.svg" alt="GitHub" width="28" height="28"></picture><br><sub>GitHub</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/apple/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/apple/light.svg" alt="Apple" width="28" height="28"></picture><br><sub>Apple</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/microsoft/default.svg" alt="Microsoft" width="28" height="28"><br><sub>Microsoft</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/discord/default.svg" alt="Discord" width="28" height="28"><br><sub>Discord</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/slack/default.svg" alt="Slack" width="28" height="28"><br><sub>Slack</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/gitlab/default.svg" alt="GitLab" width="28" height="28"><br><sub>GitLab</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/linkedin/default.svg" alt="LinkedIn" width="28" height="28"><br><sub>LinkedIn</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><picture><source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/brands/x-dark.svg"><img src="../../.github/readme/brands/x-light.svg" alt="X" width="28" height="28"></picture><br><sub>X</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/twitch/default.svg" alt="Twitch" width="28" height="28"><br><sub>Twitch</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/spotify/default.svg" alt="Spotify" width="28" height="28"><br><sub>Spotify</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/notion/default.svg" alt="Notion" width="28" height="28"><br><sub>Notion</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/figma/default.svg" alt="Figma" width="28" height="28"><br><sub>Figma</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/linear/default.svg" alt="Linear" width="28" height="28"><br><sub>Linear</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/vercel/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/vercel/light.svg" alt="Vercel" width="28" height="28"></picture><br><sub>Vercel</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/reddit/default.svg" alt="Reddit" width="28" height="28"><br><sub>Reddit</sub></a></td></tr>
</table>

</details>

<details>
<summary><b>Identity providers</b></summary>

<table>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><picture><source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/brands/okta-dark.svg"><img src="../../.github/readme/brands/okta-light.svg" alt="Okta" width="28" height="28"></picture><br><sub>Okta</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/auth0/default.svg" alt="Auth0" width="28" height="28"><br><sub>Auth0</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/keycloak/default.svg" alt="Keycloak" width="28" height="28"><br><sub>Keycloak</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/auth/oauth#built-in-providers"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/authentik/default.svg" alt="authentik" width="28" height="28"><br><sub>authentik</sub></a></td></tr>
</table>

</details>

<details>
<summary><b>Framework adapters</b></summary>

<table>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/adapters/nextjs"><picture><source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/brands/nextdotjs-dark.svg"><img src="../../.github/readme/brands/nextdotjs-light.svg" alt="Next.js" width="28" height="28"></picture><br><sub>Next.js</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/adapters/hono"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/hono/default.svg" alt="Hono" width="28" height="28"><br><sub>Hono</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/adapters/express"><picture><source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/brands/express-dark.svg"><img src="../../.github/readme/brands/express-light.svg" alt="Express" width="28" height="28"></picture><br><sub>Express</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/adapters/fastify"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/fastify/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/fastify/light.svg" alt="Fastify" width="28" height="28"></picture><br><sub>Fastify</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/adapters/nestjs"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/nestjs/default.svg" alt="NestJS" width="28" height="28"><br><sub>NestJS</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/adapters/nuxt"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/nuxt/default.svg" alt="Nuxt" width="28" height="28"><br><sub>Nuxt</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/adapters/sveltekit"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/svelte/default.svg" alt="SvelteKit" width="28" height="28"><br><sub>SvelteKit</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/adapters/astro"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/astro/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/astro/light.svg" alt="Astro" width="28" height="28"></picture><br><sub>Astro</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/adapters/solidstart"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/solidjs/default.svg" alt="SolidStart" width="28" height="28"><br><sub>SolidStart</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/adapters/tanstack"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/tanstack/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/tanstack/default.svg" alt="TanStack Start" width="28" height="28"></picture><br><sub>TanStack Start</sub></a></td></tr>
</table>

</details>

<details>
<summary><b>Databases and MCP</b></summary>

<table>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/database"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/sqlite/default.svg" alt="SQLite" width="28" height="28"><br><sub>SQLite</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/database"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/postgresql/default.svg" alt="PostgreSQL" width="28" height="28"><br><sub>PostgreSQL</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/database"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/turso/default.svg" alt="libSQL" width="28" height="28"><br><sub>libSQL</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/database"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/cloudflare/default.svg" alt="Cloudflare D1" width="28" height="28"><br><sub>Cloudflare D1</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/database"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/mysql/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/mysql/light.svg" alt="MySQL (experimental)" width="28" height="28"></picture><br><sub>MySQL (experimental)</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/use-cases/mcp-server-behind-oauth"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/model-context-protocol/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/model-context-protocol/light.svg" alt="MCP" width="28" height="28"></picture><br><sub>MCP</sub></a></td></tr>
</table>

</details>

<details>
<summary><b>Every provider id</b></summary>

`apple`, `atlassian`, `auth0`, `authentik`, `bitbucket`, `box`, `cloudflare`, `cognito`, `coinbase`, `discord`, `dropbox`, `facebook`, `figma`, `gitea`, `github`, `gitlab`, `google`, `huggingface`, `kakao`, `keycloak`, `kick`, `line`, `linear`, `linkedin`, `microsoft`, `naver`, `notion`, `okta`, `onelogin`, `patreon`, `paybin`, `paypal`, `polar`, `railway`, `reddit`, `roblox`, `salesforce`, `slack`, `spotify`, `tiktok`, `twitch`, `twitter`, `vercel`, `vk`, `wechat`, `wordpress`, `yahoo`, `yandex`, `zitadel`, `zoom`.

</details>


[状态与稳定性](../../README.md#status) · [完整文档(英文)](https://docs.theauth.dev) · [GitHub](https://github.com/glincker/theauth) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## 安全

[请按照安全策略私下报告漏洞,不要提交公开 issue。](../../SECURITY.md)
