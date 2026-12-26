<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <b>简体中文</b> · <a href="README.ja.md" hreflang="ja">日本語</a> · <a href="README.es.md" hreflang="es">Español</a> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

# theAuth:面向用户与 AI 代理的 TypeScript 身份认证库

用户负责登录,代理受到限制。theAuth 是运行在你自己应用和数据库中的自托管认证与授权库:为用户提供登录,为 AI 代理提供有范围、可撤销、可审计的访问权限。MIT 许可。

> [!NOTE]
> 本页是英文 README 的简短译本,如有差异以英文版为准。

## 安装

```bash
npm install @glinr/theauth
```

## 快速开始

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

## 主要功能

- 代理令牌、权限、委派与审批
- 审计日志,可选防篡改链
- MCP OAuth 2.1 授权服务器
- 邮箱密码、魔法链接、通行密钥、TOTP 与 40 多个 OAuth 提供商
- 组织、API 密钥、OIDC SSO、SCIM、SAML(实验性)

[状态与稳定性](../../README.md#status) · [完整文档(英文)](https://docs.theauth.dev) · [GitHub](https://github.com/glincker/theauth) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## 安全

[请按照安全策略私下报告漏洞,不要提交公开 issue。](../../SECURITY.md)
