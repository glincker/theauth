---
"@glinr/theauth": patch
---

- Device authorization: wrong user codes are counted before the lookup, so parallel guesses cannot pass the limit. A fast poll no longer rewrites the grant, and only one of an approval and a denial wins.
- Behaviour change: when the code request named a `client_id`, `POST /auth/device/token` now needs the same `client_id` and answers `invalid_grant` otherwise.
