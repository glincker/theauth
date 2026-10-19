---
"@glinr/theauth": patch
---

Fix the hourly call budget (`maxCallsPerHour`, table `theauth_rate_limits`). It read the counters and then wrote one back, so parallel calls could all see room and pass the limit. The count is now reserved first with one guarded increment (or an insert on a deterministic bucket id), then summed, and a call over the limit hands its slot back. A call may be refused when it would just have fit, but the budget is never exceeded.
