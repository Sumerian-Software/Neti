# Changelog

Notable changes to Neti. Versions follow [Semantic Versioning](https://semver.org); before 1.0, a minor version may include breaking changes, which are called out here. Container images are published as `ghcr.io/redanthrax/neti:<version>`.

## [0.1.1] - 2026-12-20

### Added
- Container images for arm64 as well as amd64, published as one multi-platform image.

## [0.1.0] - 2026-12-20

The first release.

### Gateway
- One MCP endpoint (`/mcp`) in front of any number of remote MCP servers, with each server's tools offered as `<server>__<tool>`.
- Servers authenticate with nothing, a shared API key, or each person's own OAuth sign-in, with per-person connections on the account pages.
- Per-person rate limits, timeouts, progress, and clear errors returned to the AI.

### Sign-in
- An OAuth 2.1 authorization server for AI clients: PKCE, pinned clients, client metadata documents and optional dynamic registration, consent, refresh-token rotation with replay detection.
- People sign in through any OpenID Connect provider, with presets for Microsoft Entra ID and Google, required claims and allowed domains.
- Sign-ins survive restarts with Postgres alone; Redis is needed only for several nodes.
- Every caller is a person: there are no machine clients.

### Access and administration
- An admin console for servers, access, people, roles, sign-in, approvals, prompt security and the audit log, with owners, roles and fine-grained permissions.
- Access per server (nobody, groups or everyone) and per tool, with tool policies, overrides and retired tools.
- A fresh sign-in for high-impact admin changes, and a security posture panel that checks the installation against the levels in the security guide (`Neti:Security:Level`).
- First-time setup with a one-time code and a guided wizard.

### Approvals
- Risk assessment of every call, holds until the requester confirms or a second person approves, standing approvals for lower-risk tools, and notifications by email, Microsoft Graph, Teams and webhook.

### Prompt security
- Scans of tool descriptions, arguments and results for prompt injection and leaked secrets, in Monitor or Enforce, gateway-wide or per server, with custom rules, triage and exceptions.

### Audit
- An append-only audit trail of sign-ins, tool calls, decisions and admin changes, with search, downloads, retention, and delivery to webhook and OTLP destinations or configured exporters.

### Operations
- Memory mode for trying Neti out, Postgres for one node, Postgres and Redis for several; migrations with a `migrate` command, health and readiness endpoints, network allowlists per surface, and a Docker Compose file.
