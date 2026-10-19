---
"@glinr/theauth": patch
---

Magic link and email OTP now mark the address verified when the link or code is redeemed. Before, an existing account that was created unverified stayed unverified after its owner proved the mailbox, so a squatter who registered the address first kept whatever credentials they had planted.

New option `clearUnverifiedCredentials` on `magicLink` and `emailOtp` (default `false`). When it is on and the account was unverified until the proof, the passwords, linked providers, passkeys and sessions on it are deleted first, which closes account pre-hijacking. It is off by default in this patch because deleting credentials would surprise 1.x apps whose users sign up unverified and use a password; turn it on if any of your sign-up paths creates credentials before the address is verified. Version 2 clears them by default.
