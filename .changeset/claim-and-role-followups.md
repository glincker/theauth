---
"@glinr/theauth": minor
---

Security fixes:

- The `organization()` plugin no longer lets an admin hand out, change or remove a role holding permissions the admin lacks. Revoking an invitation over HTTP needs the same rank.
- Breaking over HTTP: accepting an organization invitation needs a verified address. `allowUnverifiedInvitationAccept: true` restores the old behaviour.
- An email verification token only verifies the account while its address is still the account's own.
- The mailbox claim leaves accounts the email package already verified untouched, also removes pending mobile sign-in codes and OAuth authorization codes, and sweeps twice so credentials written while it runs do not survive.
