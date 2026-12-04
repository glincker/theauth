---
"@glinr/theauth-cli": patch
---

- `loginWithDeviceFlow` sends `client_id` with every token poll. A 1.3.0 server needs it when the code request named one.
