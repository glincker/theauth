---
"@glinr/theauth-email": patch
---

- When someone signs up again for an unverified address with a different password, neither password is trusted any more. Using the verification link then removes the stored password, ends the account's sessions and returns `passwordResetRequired: true`. The owner sets a password through the reset flow, which also verifies the address. A normal sign-up and a repeated one with the same password work as before.
