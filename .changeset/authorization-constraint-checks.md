---
"@glinr/theauth": major
---

Tighten authorization constraint checks.

- Delegation keeps all of the parent's `allowedArgPatterns` and adds the child's (previously only the shared ones were kept).
- A delegated grant now carries the constraints of every parent rule that overlaps the requested resource and action, combined to the strictest. A broad grant can therefore require approval or deny in places where one narrower parent rule did not. Delegations created earlier keep their stored constraints: revoke and create them again.
- `guardTool` and `guardTools` pass the call arguments to the policy, so argument patterns apply and an approval is bound to those arguments. The arguments are now stored on approval requests and in audit rows. A string or array argument appears as `{ input: value }`.
- A permission with `allowedArgPatterns` now denies a call that sends no `arguments`. Send `{}` for a call that has none. Callers that cannot send arguments, such as the gateway's required permissions, are denied on such permissions.
- `relation` on a permission is now stored and returned by agent create and update, ephemeral sessions and the HTTP routes. It was dropped before, which made the permission unconditional. Permissions already stored that way have no relation: set them again.
- `authorize`, the vault and offline device bundles cannot evaluate a relation, so a permission with one does not grant there. A permission with a `relation` cannot be delegated. The vault also denies a permission that carries any constraint, since it cannot enforce one.
- The policy cache now keys on both `agentId` and `userId`, so one user's decision is not served to another, and `policy.invalidate` works with either.
- `policy.evaluate` applies `timeWindow`, `ipAllowlist` and the other constraints before it asks for or spends an approval, so a call that fails them is denied.
- Delegation is refused when an overlapping parent rule for the action has both a `relation` and constraints.
- A delegated `ipAllowlist` keeps the narrower entry when one address range contains the other.
- The approval hash covers every argument, including `approvalId`, `inputProvenance` and `theauth*` names, and rejects `Map`, `Set` and other non-plain objects. Approvals already pending for calls with those names must be requested again.
- A `relation` rule with constraints now blocks in offline device bundles.
- Denial reasons no longer contain argument values. Audit rows and the approval webhook carry arguments with secret-looking keys redacted and a size cap.
- The Python and Go SDKs send an empty `arguments` object when you set one. When you set none, the field is left out and patterned permissions deny. Approval requests keep the raw arguments, because the approval is bound to them.
- IP allowlist entries with a malformed prefix, such as `10.0.0.0/8abc` or one with a trailing space, now match nothing. Check stored entries before upgrading.
