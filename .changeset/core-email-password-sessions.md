---
"@glinr/theauth": minor
---

Changing a password through the core `emailPassword` module now ends all of the user's sessions, like the username module. A caller who presented a session gets a replacement in `result.session` and the session cookie. Set `emailPassword.revokeSessionsOnPasswordChange` to `false` to keep existing sessions.
