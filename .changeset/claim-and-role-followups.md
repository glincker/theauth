---
"@glinr/theauth": minor
---

Security fixes:

- Nobody can create, hand out, change or remove an organization role holding permissions they lack, through `org.handleRequest` or the `organization()` plugin. Revoking an invitation needs the same rank.
- `POST /auth/verify-email/send` only mails the signed-in account's own address.
- Breaking over HTTP: accepting an organization invitation needs a verified address. `allowUnverifiedInvitationAccept: true` restores the old behaviour.
- An email verification token only verifies the account while its address is still the account's own.
- The mailbox claim leaves accounts the email package already verified untouched, also removes pending mobile sign-in codes and OAuth authorization codes, and sweeps twice so credentials written while it runs do not survive.
