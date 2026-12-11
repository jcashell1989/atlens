# Security Policy

`atlens` indexes private ATProto `personalspace` vaults and optionally exposes HTTP, MCP, and read-only SQL interfaces. Security issues are taken seriously.

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities (authentication bypass, SQL sandbox escape, secret leakage, denial of service, etc.).

Instead, report privately to:

- **Email:** `julian@levhicks.com`
- **Bluesky / ATProto:** `@julian.levhicks.com`

Include a clear description of the issue, reproduction steps or a minimal proof of concept, and any affected version/commit. You can expect an initial response within a few days.

## Scope & Hardening Notes

See [docs/security.md](docs/security.md) for the threat model, authentication defaults, read-only SQL guarantees, blob size caps, and secret-redaction caveats.
