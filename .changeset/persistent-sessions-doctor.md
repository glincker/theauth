---
"@glinr/theauth-cli": minor
---

`theauth doctor` and `theauth doctor --security` check persistent session lifetimes. `persistent.lifetime_long` fires when `idleTimeoutMs` is over 30 days or `absoluteLifetimeMs` over 90 days. `persistent.idle_missing` fires when `idleTimeoutMs` is not shorter than `absoluteLifetimeMs`. The security linter reports them as `sec.persistent.lifetime_long` and `sec.persistent.idle_missing`. Move the two ceilings with `THEAUTH_DOCTOR_PERSISTENT_MAX_IDLE_MS` and `THEAUTH_DOCTOR_PERSISTENT_MAX_ABSOLUTE_MS`.
