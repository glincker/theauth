---
"@glinr/theauth": patch
---

Automatic migrations work on Cloudflare D1. `createTheAuth` with `provider: "d1"` threw `TheAuth schema: unsupported provider "d1"` unless `skipMigrations: true` was set, and a `drizzle(env.DB)` handle with `dialect: "sqlite"` returned before its tables existed. Schema statements are now sent in `batch()` calls to stay within D1's per request query limit. Plugin migrations also run on D1 and on `sqlite-native`, where they threw `unsupported provider`.
