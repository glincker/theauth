---
"@glinr/theauth": patch
---

- Phone sign-in: the per code attempt cap is now a single conditional write, a code signs in once, and a number gets 10 wrong guesses per hour across resent codes (`phone.attemptLimit`, `phone.attemptStorage`).
