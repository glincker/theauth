---
"@glinr/create-theauth-app": patch
---

Fix two starter templates. `next-saas`: pages no longer return 500, and the `db:push` step and `drizzle.config.ts` are gone because theAuth creates its tables on the first request. `cloudflare-workers`: `npm install` resolves with current wrangler, the Worker bundles, and D1 tables are created with the new `db:migrate:local` and `db:migrate` scripts.
