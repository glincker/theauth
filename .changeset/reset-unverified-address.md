---
"@glinr/theauth": patch
"@glinr/theauth-email": patch
---

When email verification is optional, completing a password reset on an address that has never been verified now removes every other sign-in method and credential on the account before the new password is set. Confirming the address through a verification link does not remove them. Agent tokens issued before the reset stay valid until they expire.
