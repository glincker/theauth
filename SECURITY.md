# Security Policy

## Supported Versions

Packages are versioned independently. Security fixes go to the latest release line of each package. [STABILITY.md](STABILITY.md) covers what happens across major versions. The lines below are what npm served on 2026-12-03:

| Package | Supported line on npm |
| ------- | --------------------- |
| `@glinr/theauth` (core) | 1.2.x |
| `@glinr/theauth-client`, `-mcp` | 1.1.x |
| `@glinr/theauth-cli` | 1.2.x |
| `@glinr/theauth-gateway` | 4.0.x |
| `@glinr/theauth-react` | 0.7.x |
| `@glinr/theauth-expo` | 0.4.x |
| `@glinr/theauth-vue`, `-svelte`, `-electron`, `-dashboard`, `-ui` | 0.3.x |
| `@glinr/theauth-ui-headless`, `-test-utils` | 0.2.x |

## Reporting a Vulnerability

TheAuth takes security seriously. If you discover a security vulnerability, please report it responsibly.

**Do NOT open a public GitHub issue for security vulnerabilities.**

### How to report

**Option 1 (preferred):** Use GitHub's private vulnerability reporting:
[github.com/glincker/theauth/security/advisories/new](https://github.com/glincker/theauth/security/advisories/new)

**Option 2:** Email **support@glinr.com** with the subject `[Security] theauth vulnerability` and include:

1. Description of the vulnerability
2. Steps to reproduce
3. Impact assessment
4. Any suggested fixes (optional)

### What to expect

- **Acknowledgment** within 48 hours
- **Assessment** within 5 business days
- **Fix timeline** communicated within 10 business days
- **Public disclosure** within 90 days of confirmation, coordinated with the reporter. If a fix cannot ship in that window, we will still disclose so users can mitigate.
- **Credit** in the security advisory (unless you prefer anonymity)

### Scope

The following are in scope:
- Authentication bypass
- Authorization flaws (permission escalation, delegation bypass)
- Token leakage or prediction
- Session fixation or hijacking
- SQL injection
- Cross-site scripting (XSS) in UI components
- Cross-site request forgery (CSRF) bypass
- Cryptographic weaknesses
- Information disclosure

### Out of scope

- Denial of service (DoS)
- Social engineering
- Issues in dependencies (report to the upstream project)
- Issues requiring physical access

## Security best practices

When using TheAuth in production:

1. **Always use HTTPS** in production
2. **Set strong session secrets** - never use defaults
3. **Enable rate limiting** to prevent brute force
4. **Use HIBP checking** for password breach detection
5. **Enable TOTP or passkeys** for admin accounts
6. **Rotate API keys** regularly
7. **Monitor the audit trail** for anomalies
8. **Keep theauth updated** to the latest version

## Dependencies

theAuth core (`@glinr/theauth`) has 4 runtime dependencies:
- `drizzle-orm`: SQL query builder
- `jose`: JWT/JWS/JWE implementation
- `sql.js`: SQLite compiled to WebAssembly, used for the in-memory provider
- `zod`: schema validation

The list comes from `packages/core/package.json` and was checked on 2026-10-31.

We actively monitor these for vulnerabilities via GitHub Dependabot.
