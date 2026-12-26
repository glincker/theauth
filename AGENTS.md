# Agent guide

theAuth is self-hosted auth for people and AI agents, published as `@glinr/theauth`.

## Using the library

- Docs index: https://docs.theauth.dev/llms.txt (full text: https://docs.theauth.dev/llms-full.txt)
- Docs MCP server: https://docs.theauth.dev/mcp
- Integration skill: [skills/theauth/SKILL.md](skills/theauth/SKILL.md)
- Rules to copy into an app: [templates/ai-rules/AGENTS.md](templates/ai-rules/AGENTS.md)

## Working on this repository

- Layout: `packages/core` is the library, `packages/adapters` the framework adapters, `docs` the site.
- Install with `pnpm install`, then `pnpm build`, `pnpm typecheck`, `pnpm lint`.
- Test what you changed with `pnpm test:affected`.
- A change users can notice needs a changeset (`pnpm changeset`).
- Report vulnerabilities privately, as in [SECURITY.md](SECURITY.md).
