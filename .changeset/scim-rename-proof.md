---
"@glinr/theauth": patch
---

- After SCIM changes the address of a proven account, invitation acceptance waits until the new address is proven, and that proof keeps the account's credentials.
- Password reset and verification links mailed to the previous address stop working, from core and from the email package.
