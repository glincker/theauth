<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <a href="README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <a href="README.ja.md" hreflang="ja">日本語</a> · <a href="README.es.md" hreflang="es">Español</a> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <b>हिन्दी</b></p>

# theAuth: उपयोगकर्ताओं और AI एजेंटों के लिए TypeScript ऑथेंटिकेशन लाइब्रेरी

आपके उपयोगकर्ता लॉग इन करते हैं। आपके एजेंटों पर सीमाएँ होती हैं। theAuth एक self-hosted ऑथेंटिकेशन और ऑथराइज़ेशन लाइब्रेरी है जो आपके ऐप और आपके डेटाबेस में चलती है: लोगों के लिए साइन-इन, और AI एजेंटों के लिए सीमित, रद्द की जा सकने वाली और ऑडिट की गई पहुँच। MIT लाइसेंस।

> [!NOTE]
> यह अंग्रेज़ी README का संक्षिप्त अनुवाद है। अंतर होने पर अंग्रेज़ी संस्करण मान्य है।

## इंस्टॉल करें

```bash
npm install @glinr/theauth
```

## त्वरित शुरुआत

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

## मुख्य सुविधाएँ

- एजेंट टोकन, अनुमतियाँ, डेलीगेशन और अप्रूवल
- ऑडिट लॉग, वैकल्पिक tamper-evident chain के साथ
- MCP OAuth 2.1 ऑथराइज़ेशन सर्वर
- ईमेल और पासवर्ड, मैजिक लिंक, पासकी, TOTP और 40 से अधिक OAuth प्रोवाइडर
- ऑर्गनाइज़ेशन, API कुंजियाँ, OIDC SSO, SCIM, SAML (प्रायोगिक)

[स्थिति और स्थिरता](../../README.md#status) · [पूरा दस्तावेज़ (अंग्रेज़ी में)](https://docs.theauth.dev) · [GitHub](https://github.com/glincker/theauth) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## सुरक्षा

[कमज़ोरी की रिपोर्ट सुरक्षा नीति के अनुसार निजी तौर पर करें, सार्वजनिक issue में नहीं।](../../SECURITY.md)
