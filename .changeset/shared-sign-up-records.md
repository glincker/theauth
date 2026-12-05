---
"@glinr/theauth": patch
"@glinr/theauth-email": patch
---

- Core and the email package now read each other's record of a repeated sign-up. Settling it in the email package also clears the account's core credentials, so upgrade both packages together.
- `createEmailAuth` refuses Postgres, MySQL and D1 databases with a clear error. It needs a synchronous SQLite driver.
