---
"@glinr/theauth": patch
---

- The approval hash now throws on a string with a lone surrogate, in the action, the resource or the arguments, where it used to replace it with U+FFFD. Such a request cannot be created or matched.
