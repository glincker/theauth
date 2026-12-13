---
"@glinr/theauth-dashboard": patch
---

Publish the embeddable component. Version 0.4.0 contains only the standalone app, so `import { TheAuthDashboard } from "@glinr/theauth-dashboard"` fails to resolve. The package now ships `dist/index.js` with type declarations and a `"use client"` directive, plus a compiled stylesheet that you import from `@glinr/theauth-dashboard/styles.css`. `@glinr/theauth-dashboard/package.json` is also exported, which the CLI uses to find the standalone app.
