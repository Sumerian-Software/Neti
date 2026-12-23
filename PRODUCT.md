# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Neti is used inside a managed service provider (MSP). The admin UI (`/admin`) has three groups of users:

- **Platform and security leads**, a small group who register the MCP servers technicians reach through Neti, choose how each one authenticates, and set gateway-wide policies such as prompt security.
- **Service desk managers**, who check who used which tools and when, look into incidents, and answer questions from clients or insurers using the audit log.
- **Compliance staff and auditors**, who mostly read: they pull audit evidence and confirm exports reach the MSP's log pipeline.

Technicians are the gateway's end users. They reach Neti through MCP clients such as Claude Desktop, and only see the account pages (`/account/connections`), where each technician links their own account at servers that act on their behalf.

## Product Purpose

Neti is an MCP gateway. It puts one authenticated, audited entry point in front of the MCP servers an MSP's technicians use: PSA, RMM, Microsoft 365 administration, documentation and similar tools. Each technician signs in once through the MSP's identity provider and gets every enabled server's tools under one connection. Shared credentials stay encrypted in Neti and never reach a laptop. Servers that support it are called as the individual technician, through their own OAuth sign-in, and every call is recorded against a named person.

Success means an MSP can give its technicians AI tooling across its whole stack while being able to say, for any action, who did it, through which tool, and when.

## Positioning

Self-hosted and open source: each MSP runs its own Neti in front of its own tools. The core is vendor-neutral and works with any OIDC provider and any remote MCP server, but product decisions are made for MSP work: per-technician identity at each backend, a complete audit trail that can be exported, and keeping credentials out of client hands. It is not a hosted multi-tenant service and not a marketplace of servers.

## Operating Context

- Run by the MSP on its own infrastructure (Docker or Kubernetes), with Postgres and optionally Redis, behind the MSP's TLS.
- Technicians use MCP clients (Claude Desktop and others) all day. Administrators open the admin UI when changing configuration, investigating, or gathering evidence, usually at a desk.
- Audit events also leave Neti over OpenTelemetry (OTLP), to a file or to stdout, toward the MSP's SIEM or log platform. The admin UI shows each exporter's health.

## Capabilities and Constraints

- **Built:**
  - OAuth 2 authorization server for MCP clients: static clients, dynamic registration and client metadata documents.
  - Sign-in through any OIDC provider, with providers configured or added in the admin UI (Entra, Google Workspace and generic OIDC presets).
  - A guided first-time setup, gated by a one-time code from the log.
  - A registry of backend MCP servers with no auth, a shared API key, a shared client id and secret, or per-user OAuth.
  - Per-technician connections with encrypted, refreshed tokens.
  - A gateway that merges tools as `<server>__<tool>`, applies access groups and per-tool policy, and notifies clients when their tools change.
  - Prompt security that scans arguments, results and tool descriptions in Monitor or Enforce mode.
  - Roles and permissions, owners, and Neti's own read-only MCP tools.
  - An append-only audit log, written automatically for admin changes, with downloads and exporters.
- **Admin UI pages:** Dashboard, MCP servers, Access, Sign-in, Roles, Prompt security, and Audit log (with destinations and export status).
- **Stack:** .NET, Blazor Interactive Server with MudBlazor for the admin UI. The sign-in, consent and account pages are server-rendered HTML outside the Blazor app.
- **Desktop-first:** designed for wide screens at a desk. Phones only need to work.
- **No external assets:** the UI loads nothing from CDNs or third parties. Fonts and scripts are served by Neti, for locked-down networks.
- **Terminology:** "server" means a backend MCP server registered in Neti; "connection" means a technician's own sign-in at a per-user server; tools are named `<server>__<tool>`.

## Brand Commitments

- The product name is **Neti** and stays fixed. There is no company branding in the public repo.

## Evidence on Hand

- No customer data, testimonials, metrics or case studies exist. Screens use sample or local test data, and nothing should be presented as real usage figures.

## Product Principles

1. **Every action has a name on it.** Calls run as, and are recorded against, the individual person wherever the backend allows.
2. **Secrets stay in Neti.** Credentials are encrypted at rest, never shown back, and never handed to clients.
3. **Evidence first.** What happened, who did it and when must be quick to find and safe to hand to an auditor.
4. **Vendor-neutral core, MSP-shaped product.** No assumption about a specific PSA, RMM or identity provider.
5. **Runs anywhere the MSP does.** Self-hosted, no external dependencies at runtime.
