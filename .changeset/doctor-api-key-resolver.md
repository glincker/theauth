---
"@glinr/theauth-cli": patch
---

- `theauth doctor --security` reports `sec.api_keys.no_scope_resolver` even when the `org` module is set, because organization roles no longer grant API key permissions.
