<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <a href="README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <b>日本語</b> · <a href="README.es.md" hreflang="es">Español</a> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

# theAuth:ユーザーと AI エージェントのための TypeScript 認証ライブラリ

ユーザーはログインし、エージェントには制限がかかります。theAuth は自分のアプリとデータベースで動くセルフホスト型の認証・認可ライブラリです。人にはサインインを、AI エージェントには範囲を限定でき、取り消しと監査が可能なアクセスを提供します。MIT ライセンス。

> [!NOTE]
> このページは英語版 README の要約訳です。内容が異なる場合は英語版が正です。

## インストール

```bash
npm install @glinr/theauth
```

## クイックスタート

```javascript
import { createTheAuth, users } from "@glinr/theauth";

const auth = await createTheAuth({
  database: { provider: "sqlite", url: ":memory:" },
  agents: { enabled: true },
});

// Every agent has a human owner.
const now = new Date();
await auth.db.insert(users).values({
  id: "user-1", email: "owner@example.com", name: "Owner", createdAt: now, updatedAt: now,
});

const agent = await auth.agent.create({
  ownerId: "user-1",
  name: "github-reader",
  type: "autonomous",
  permissions: [{ resource: "mcp:github:*", actions: ["read"] }],
});

const read = await auth.authorize(agent.id, { action: "read", resource: "mcp:github:repos" });
const write = await auth.authorize(agent.id, { action: "write", resource: "mcp:github:repos" });
console.log(read.allowed, write.allowed); // true false
console.log(write.reason); // why it was denied
```

## 主な機能

- エージェントトークン、権限、委任、承認
- 監査ログ(改ざん検知チェーンは任意)
- MCP OAuth 2.1 認可サーバー
- メールとパスワード、マジックリンク、パスキー、TOTP、40 以上の OAuth プロバイダー
- 組織、API キー、OIDC SSO、SCIM、SAML(実験的)

[ステータスと安定性](../../README.md#status) · [詳しいドキュメント(英語)](https://docs.theauth.dev) · [GitHub](https://github.com/glincker/theauth) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## セキュリティ

[脆弱性は公開 issue ではなく、セキュリティポリシーに従って非公開で報告してください。](../../SECURITY.md)
