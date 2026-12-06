---
"@glinr/create-theauth-app": patch
---

Fix the scaffolder crashing on start with `SyntaxError: Invalid or unexpected token`. The built bin had two shebang lines. The package README now uses the scoped name, `npm create @glinr/theauth-app@latest`.
