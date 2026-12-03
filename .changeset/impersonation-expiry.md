---
"@glinr/theauth": patch
---

Security fix: impersonation sessions lasted for the normal session `maxAge` and not for `impersonationTtlSeconds` (default one hour). `admin.impersonate` now creates them with that deadline, capped by `maxAge`, and returns the real `expiresAt`. Impersonation sessions issued before the upgrade are rejected once their recorded deadline has passed.
