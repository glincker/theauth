---
"@glinr/theauth": patch
---

Fix the delegation subset check so an agent holding an exact resource such as `tool:db` can no longer delegate a deeper resource such as `tool:db:secrets`. The subset check now agrees with the runtime matcher. Use a wildcard grant (`tool:db:*`) when an agent should be able to delegate everything below a resource.
