<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <a href="README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <a href="README.ja.md" hreflang="ja">日本語</a> · <a href="README.es.md" hreflang="es">Español</a> · <b>Português (Brasil)</b> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

# theAuth: biblioteca de autenticação TypeScript para usuários e agentes de IA

Seus usuários fazem login. Seus agentes têm limites. theAuth é autenticação e autorização auto-hospedada que roda na sua aplicação e no seu banco de dados: login para pessoas e acesso com escopo, revogável e auditado para agentes de IA. Licença MIT.

> [!NOTE]
> Esta é uma tradução resumida do README em inglês. Em caso de diferença, vale o inglês.

## Instalação

```bash
npm install @glinr/theauth
```

## Início rápido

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

## Recursos

- Tokens de agente, permissões, delegação e aprovações
- Trilha de auditoria, com cadeia à prova de adulteração opcional
- Servidor de autorização MCP OAuth 2.1
- E-mail e senha, links mágicos, passkeys, TOTP e mais de 40 provedores OAuth
- Organizações, chaves de API, SSO OIDC, SCIM, SAML (experimental)

[Status e estabilidade](../../README.md#status) · [Documentação completa (em inglês)](https://docs.theauth.dev) · [GitHub](https://github.com/glincker/theauth) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## Segurança

[Reporte vulnerabilidades em particular seguindo a política de segurança, não em uma issue pública.](../../SECURITY.md)
