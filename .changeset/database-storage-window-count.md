---
"@glinr/theauth": patch
---

Security fix: `databaseStorage().incr` now counts every call when several callers open a new window at the same time. Rate limits, lockouts and single-use replay checks backed by the database store could otherwise let more than one caller through.
