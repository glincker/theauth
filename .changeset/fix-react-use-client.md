---
"@glinr/theauth-react": patch
---

Mark both entry points (`@glinr/theauth-react` and `@glinr/theauth-react/query`) with `"use client"`, so a Next.js App Router server component such as a root layout can render `TheAuthProvider`. Version 0.9.0 fails there with `createContext is not a function`.
