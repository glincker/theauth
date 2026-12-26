---
"@glinr/theauth": major
---

Core now runs on zod 4.6.6, past the published zod 3 advisory, and the `mysql2` peer floor is 3.25.0. The generated OpenAPI document is unchanged.

What you may notice:

- Exported schema constants (`A2A*Schema`, `Mcp*Schema`, the verifiable credential schemas and others) are zod 4 objects. If you compose them with zod 3 schemas, read `_def` or use `.error.errors`, move to zod 4 (`.error.issues`).
- Validation messages and the `issues` entries in error details use zod 4 wording and codes. For example "Required" is now "Invalid input: expected string, received undefined".
- `defineEndpoint` accepts both zod 3 (3.24 or later) and zod 4 schemas, and `EndpointSchema` is exported.

Stricter or changed parsing to check: datetimes need seconds and a `+01:00` style offset; integers above 2^53-1 and `Infinity` are rejected; `.url()` fields are trimmed and have newlines removed; optional fields with defaults are filled in when you parse with an exported schema.
