<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <a href="README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <b>日本語</b> · <a href="README.es.md" hreflang="es">Español</a> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="../../.github/readme/hero-narrow-dark.svg">
    <source media="(max-width: 600px)" srcset="../../.github/readme/hero-narrow-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/hero-dark.svg">
    <img src="../../.github/readme/hero-light.svg" alt="theAuth. Your users. Their AI. Your rules." width="880">
  </picture>
</p>

# theAuth:ユーザーと AI エージェントのための TypeScript 認証ライブラリ

**あなたのユーザー。ユーザーの AI。ルールはあなたが決める。** 人はあなたのアプリにログインし、その人の AI エージェントに何を許すかはあなたが決めます。

theAuth は自分のアプリとデータベースで動くセルフホスト型の認証・認可ライブラリです。人にはサインインを、AI エージェントには範囲を限定でき、取り消しと監査が可能なアクセスを提供します。MIT ライセンス。

> [!NOTE]
> このページは英語版 README の要約訳です。内容が異なる場合は英語版が正です。

## クイックスタート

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

## 主な機能

- エージェントトークン、権限、委任、承認
- 監査ログ(改ざん検知チェーンは任意)
- MCP OAuth 2.1 認可サーバー
- メールとパスワード、マジックリンク、パスキー、TOTP、40 以上の OAuth プロバイダー
- 組織、API キー、OIDC SSO、SCIM、SAML(実験的)

## 対応プロバイダーとフレームワーク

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


[ステータスと安定性](../../README.md#status) · [詳しいドキュメント(英語)](https://docs.theauth.dev) · [GitHub](https://github.com/glincker/theauth) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## セキュリティ

[脆弱性は公開 issue ではなく、セキュリティポリシーに従って非公開で報告してください。](../../SECURITY.md)
