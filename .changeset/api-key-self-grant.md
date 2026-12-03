---
"@glinr/theauth": minor
---

Security fix, breaking over HTTP: a signed-in user can no longer put arbitrary permissions on their own API key through `apiKeys.handleRequest` or the `apiKeys()` plugin. Set `grantablePermissions` (what each user holds) or `adminOverride`; without them only an empty permission list is accepted and anything else answers 403 `permissions_not_grantable`. `theauth.apiKeys.create()` from server code is unchanged. Existing keys keep their permissions, so review keys users created over HTTP.
