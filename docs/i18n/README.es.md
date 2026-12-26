<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <a href="README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <a href="README.ja.md" hreflang="ja">日本語</a> · <b>Español</b> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

# theAuth: biblioteca de autenticación TypeScript para usuarios y agentes de IA

Tus usuarios inician sesión. Tus agentes tienen límites. theAuth es autenticación y autorización autoalojada que vive en tu aplicación y tu base de datos: inicio de sesión para personas y acceso acotado, revocable y auditado para agentes de IA. Licencia MIT.

> [!NOTE]
> Esta es una traducción resumida del README en inglés. Si hay diferencias, vale la versión en inglés.

## Instalación

```bash
npm install @glinr/theauth
```

## Inicio rápido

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

## Funciones

- Tokens de agente, permisos, delegación y aprobaciones
- Registro de auditoría, con cadena a prueba de manipulaciones opcional
- Servidor de autorización MCP OAuth 2.1
- Correo y contraseña, enlaces mágicos, passkeys, TOTP y más de 40 proveedores OAuth
- Organizaciones, claves API, SSO OIDC, SCIM, SAML (experimental)

[Estado y estabilidad](../../README.md#status) · [Documentación completa (en inglés)](https://docs.theauth.dev) · [GitHub](https://github.com/glincker/theauth) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## Seguridad

[Informa las vulnerabilidades en privado según la política de seguridad, no en un issue público.](../../SECURITY.md)
