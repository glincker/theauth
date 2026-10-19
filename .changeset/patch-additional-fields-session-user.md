---
"@glinr/theauth": patch
---

Security fix: the `additionalFields()` routes `GET /auth/users/fields` and `PUT /auth/users/fields` read and wrote the fields of any `userId` in the query or body. They now serve only the signed-in user and answer 403 for another user id. Sending your own id still works.
