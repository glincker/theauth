---
"@glinr/theauth": patch
---

Fix audit chain rows that contain a NUL character (U+0000), for example in a resource name, a reason or a parameter. Postgres refuses NUL in text and JSONB, and some SQLite builds cut a string at the first one, so the row read back no longer matched the hash computed before the insert and the chain failed verification for good. Audit text is now scrubbed before it is hashed: each NUL becomes U+FFFD, so the hashed text is what every backend stores.
