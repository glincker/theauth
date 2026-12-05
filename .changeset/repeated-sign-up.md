---
"@glinr/theauth": minor
"@glinr/theauth-email": patch
---

- When someone signs up again for an unverified address with a different password, neither password is trusted any more. Using a verification link then removes the account's earlier credentials and returns `passwordResetRequired: true`. The owner sets a password through the reset flow, which also verifies the address. A normal sign-up and a repeated one with the same password work as before.
