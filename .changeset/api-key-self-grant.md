---
"@glinr/theauth": patch
---

Security fix: organization roles are no longer used as the default source of API key permissions. Any signed-in user could create an organization, own it, and then mint a key with any permission, including `*`. Set `grantablePermissions` (what each user holds) or `adminOverride`; without them a key made over HTTP can only have an empty permission list. This replaces the organization default described in the 2.0.0 notes.
