---
"@glinr/theauth": minor
---

- Breaking over HTTP: `POST /auth/org/:orgId/members` no longer adds any existing user. It answers 403 unless the new `org.authorizeMemberAttach` hook returns `true`. Use invitations, or call `addMember` from your own server code, which is unchanged.
