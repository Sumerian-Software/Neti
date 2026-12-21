<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png">
  <img alt="Neti: one signed-in, audited MCP endpoint in front of every tool your technicians use" src="docs/assets/hero-light.png">
</picture>

# Neti

Neti is a self-hosted MCP gateway for managed service providers. It puts one authenticated, audited endpoint in front of the MCP servers your technicians use, such as PSA, RMM, Microsoft 365 administration and documentation. You can give them AI tooling across your whole stack and still say, for any action, who did it, through which tool, and when.

## What it does

- **One sign-in for every server.** People sign in once through your identity provider (any OpenID Connect provider) and get every server they're allowed to use under one connection. Neti is the OAuth 2.1 authorization server their AI clients talk to.
- **Each person acts as themselves.** Servers that support it are called with the person's own account, through their own OAuth sign-in. Shared credentials stay encrypted in Neti and never reach a laptop.
- **Access per server and per tool.** Choose which groups can use each server and which of its tools are offered. New servers are open to nobody until you choose.
- **Approvals for risky calls.** Neti assesses each call's risk and can hold it until the requester confirms or a second person approves, with notifications by email, Microsoft Graph, Teams or webhook.
- **Prompt security.** Tool descriptions, arguments and results are scanned for prompt injection and leaked secrets, in Monitor or Enforce.
- **A complete audit trail.** Every sign-in, tool call, decision and admin change is recorded against a named person, and can stream to your SIEM.
- **An admin console** for servers, access, roles, sign-in, approvals, prompt security and the audit log, with a security posture check against the levels in the [security guide](docs/security.md).

## Quick start

To try Neti on your own machine in memory mode, where nothing is kept after it stops:

```bash
docker build -t neti:local .
docker run --rm -p 127.0.0.1:8080:8080 \
  -e Neti__Auth__Issuer=http://localhost:8080 \
  -e Neti__Secrets__Keys__0__Id=k1 \
  -e Neti__Secrets__Keys__0__Key="$(openssl rand -base64 32)" \
  neti:local
```

Open http://localhost:8080/admin/setup and enter the setup code Neti printed in its log. The wizard connects your identity provider, tests a sign-in, makes you the owner and adds your first MCP server. Then point an AI client at `http://localhost:8080/mcp`.

For a real installation with Postgres, Redis and a public HTTPS address, follow [Getting started](docs/getting-started.md).

Released images are published as `ghcr.io/sumerian-software/neti:<version>`, for amd64 and arm64. Report security problems as described in [SECURITY.md](SECURITY.md).

## Documentation

| Page | What it covers |
|---|---|
| [Getting started](docs/getting-started.md) | Requirements, settings, running with Docker Compose, first-time setup, connecting a first AI client |
| [Configuration](docs/configuration.md) | Setting names, environment variables, secret files and user secrets, which source wins, the settings most installations use |
| [Operations](docs/operations.md) | Storage, database and migrations, Redis and several nodes, health, backups, upgrades, logging, reverse proxies |
| [Sign-in](docs/sign-in.md) | Identity providers, the OAuth server AI clients use, consent, lifetimes, account pages |
| [Admin interface](docs/admin.md) | The pages, owners, roles and permissions, fresh sign-in, the posture panel, Neti's own tools |
| [MCP servers](docs/servers.md) | Adding servers, authentication modes, per-person OAuth connections, health |
| [Access](docs/access.md) | Who can use each server, groups, tool policy, people and offboarding |
| [Gateway](docs/gateway.md) | What happens on each call: rate limits, checks, forwarding, errors, sessions |
| [Approvals](docs/approvals.md) | Risk assessment, holds, confirming and approving, standing approvals, notifications |
| [Prompt security](docs/prompt-security.md) | What is scanned, modes, rules, detections and triage |
| [Audit](docs/audit.md) | What is recorded, searching, retention, destinations and exporters |
| [Security guide](docs/security.md) | Hosting levels from Open to Private, network allowlists, offboarding, settings reference |
| [Development](docs/development.md) | Code layout, the rules the code follows, building |

## License

Neti is free software from Sumerian Software, licensed under the [GNU Affero General Public License v3](LICENSE). If you modify Neti and let others use it over a network, you must offer them your modified source. Running it unmodified for your own organisation carries no such obligation.

This work is dedicated to the glory of God, the source of every good and perfect gift. The dedication, in [NOTICE](NOTICE), is an author attribution that must be kept in every copy.

> "Whatever you do, work at it with all your heart, as working for the Lord, not for human masters." (Colossians 3:23)
