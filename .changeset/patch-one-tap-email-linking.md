---
"@glinr/theauth": patch
---

Security fix: Google One Tap signed in to any existing local account with the same email, ignoring Google's `email_verified` claim and the local verification state, and compared the address without lowercasing. Anyone who registered a victim's address first (through a path that does not verify it) could keep access after the victim later signed in with Google. One Tap now links only when Google says `email_verified` and the local address is verified, matches the address case-insensitively, and otherwise answers 409 `ACCOUNT_EXISTS`. New users are stored as verified only when Google says so.

This changes behavior for 1.x apps whose existing users have unverified emails: they now get 409 on One Tap until they sign in with their existing method and verify the address. The old behavior is the vulnerability, so the safe path is the default. To keep it anyway, set `unsafeAllowUnverifiedEmailLinking: true` on `oneTap()`.
