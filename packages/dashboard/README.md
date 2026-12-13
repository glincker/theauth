# @glinr/theauth-dashboard

[npm](https://www.npmjs.com/package/@glinr/theauth-dashboard) · [Source](https://github.com/glincker/theauth/tree/main/packages/dashboard) · [Docs](https://docs.theauth.dev/dashboard) · [All packages](https://github.com/glincker/theauth#packages)

Admin UI for managing agents, permissions, and audit logs.

[![npm](https://img.shields.io/npm/v/@glinr/theauth-dashboard)](https://www.npmjs.com/package/@glinr/theauth-dashboard)

Part of [theAuth](https://theauth.dev), open-source auth for AI agents and humans. Docs: [docs.theauth.dev](https://docs.theauth.dev).

## Install

```bash
npm install @glinr/theauth-dashboard
```

Peer dependencies: React 19+

## Usage

### Embedded component

Mount the dashboard inside your existing React app:

```tsx
import { TheAuthDashboard } from "@glinr/theauth-dashboard";
import "@glinr/theauth-dashboard/styles.css";

export function AdminPage() {
  return (
    <TheAuthDashboard
      apiUrl="http://localhost:3000"
    />
  );
}
```

`styles.css` is compiled already, so your app does not need Tailwind. Its reset and base styles apply only inside the dashboard. Its utility classes have no prefix, so they can overlap with yours if your app also uses Tailwind.

The component connects to your theAuth API and renders the full admin interface, including agent management, permission inspection, and audit log queries.

### Standalone server

Run the dashboard without a React app using the CLI:

```bash
npx @glinr/theauth-cli dashboard
# Starts on http://localhost:3100

npx @glinr/theauth-cli dashboard --port 4000 --api http://localhost:3000
```

This starts a Hono server that serves the dashboard UI and proxies API requests to your theAuth backend.

## Options

| Prop / Flag | Default | Description |
|---|---|---|
| `apiUrl` / `--api` | `http://localhost:3000` | URL of your theAuth API |
| `--port` | `3100` | Port for the standalone server |

## Built with

- React 19
- TailwindCSS 4
- TanStack Query 5
- Lucide React

## Docs and support

- Documentation: [docs.theauth.dev](https://docs.theauth.dev)
- GitHub: [github.com/glincker/theauth](https://github.com/glincker/theauth)

## Community

[![Discord](https://img.shields.io/discord/829168897080557579?style=flat-square&logo=discord&logoColor=white&label=discord&color=5865F2)](https://discord.gg/Ar5pcaZB99)

Questions and help in the `#theauth` forum on the [GLINR Discord](https://discord.gg/Ar5pcaZB99).

## License

MIT

<!-- theauth:links -->
## Learn more

- [Dashboard](https://docs.theauth.dev/dashboard)
- [All packages](https://github.com/glincker/theauth#packages)
- [GitHub Discussions](https://github.com/glincker/theauth/discussions) for questions
- [Report a security issue](https://github.com/glincker/theauth/blob/main/SECURITY.md)
