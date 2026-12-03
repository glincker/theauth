---
"@glinr/theauth": patch
---

The MySQL output of `theauth db sql` and `migrationSql()` no longer repeats the two delegation chain indexes in migration 0014, so a hand applied script runs to the end. Migration checksums are unchanged.
