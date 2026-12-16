# Neti

An MCP gateway: one authenticated MCP endpoint in front of many MCP servers, with OAuth 2.1 and a full audit trail built in.

## Layout

A modular monolith on .NET 11. Each module is its own project and depends only on `Neti.Abstractions`, never on another module; `Neti.Host` composes them.

```
src/
  Neti.Abstractions/              contracts shared by all modules (INetiModule, audit, claims, policy names)
  Neti.Persistence/               EF Core + Npgsql building block: one schema and migration history per module
  Neti.Host/                      composition root: logging, caching, Redis, Wolverine, module wiring
  Modules/
    Neti.Modules.Admin/           admin interface: Blazor Interactive Server + MudBlazor at /admin
    Neti.Modules.Audit/           audit queue, pump and Postgres store (+ .Contracts: IAuditLog)
    Neti.Modules.Auth/            OAuth 2.1 authorization server, upstream sign-in, admin sign-in
    Neti.Modules.Gateway/         the /mcp endpoint; routes to registered servers, audits every call
    Neti.Modules.Registry/        MCP servers in Postgres, changed by audited commands (+ .Contracts)
```

A module depends on `Neti.Abstractions`, `Neti.Persistence` and other modules' `.Contracts` projects only, never on another module itself. A new module implements `INetiModule` and is added to `NetiModules.All` in the host.

## Admin interface

`/admin` is a Blazor Interactive Server app with MudBlazor: a dashboard, MCP servers (add, edit, enable or disable, delete) and the audit log. Every page and the `/_blazor` circuit require an administrator; the circuit uses WebSockets only, so multiple nodes need no sticky sessions.

Administrators sign in at `/admin/signin` through the configured providers. Neti applies the provider's allow rules, then `Neti:Auth:Administrators` (listed subjects or claim rules, for example an Entra group), and issues an admin cookie that lasts at most 8 hours. Sign-ins, refusals and every change are audited. `Neti:Admin:Enabled=false` leaves the interface out of a deployment.

## Audit trail

Every MCP tool call, sign-in, token decision and admin change is written to the `audit` schema in Postgres, the system of record, and browsable on the admin Audit log page.

Exporters under `Neti:Audit:Exports` ship it onward:

- `otlp`: OpenTelemetry logs over OTLP/HTTP (JSON, gzip) to a collector or any OTLP endpoint. The endpoint and headers default to the standard `OTEL_EXPORTER_OTLP_*` variables; a custom CA and mutual TLS are supported. Each event is one log record: the JSON event is the body, and the fields are attributes (`event.name=neti.audit`, `user.id`, `user.name`, `neti.audit.*`).
- `file`: JSON Lines, rotated by size, fsynced per batch.
- `stdout`: JSON Lines with `"log_type":"neti.audit"`, for container log pipelines.

Delivery is at least once and in commit order. Each exporter keeps a checkpoint in Postgres and advances it only when a batch is accepted (a 2xx answer for OTLP), so destination outages and restarts lose nothing. With several nodes, one node per exporter does the shipping (a Postgres advisory lock) and another takes over if it stops; a file exporter therefore writes on whichever node leads. The Audit log page shows each exporter's backlog, last success and last error. Requires Postgres 13 or later.

## Database

Postgres is required (`ConnectionStrings:Postgres`). Each module owns a schema (`registry`, `audit`) with its own EF Core migrations, kept in the module under `Persistence/Migrations`. Development applies them at startup; deployments run `Neti migrate` as a job first (the Compose file does). Add a migration with:

```bash
dotnet tool restore
dotnet dotnet-ef migrations add <Name> --project src/Modules/Neti.Modules.<Module> \
  --startup-project src/Modules/Neti.Modules.<Module> --output-dir Persistence/Migrations
```

`/ready` reports unhealthy while Postgres or Redis is unreachable.

## OAuth

Neti is the OAuth 2.1 authorization server for its MCP endpoint. It issues its own opaque, audience-bound tokens (`neti_at_…`, `neti_rt_…`, stored only by hash) and never passes an upstream provider's tokens on.

### Signing people in

`/authorize` hands sign-in to an upstream provider configured under `Neti:Auth:Providers` (examples in `.env.example`):

- `entra`: Microsoft Entra ID, single tenant or `organizations` with `AllowedTenants`. Users are identified by their object id (`oid`).
- `oidc`: any OpenID Connect provider, by issuer URL.
- `oauth2`: a plain OAuth2 provider with no ID token; the userinfo JSON supplies the identity.

With several providers Neti shows a chooser. Each provider can restrict who signs in with `AllowedTenants`, `AllowedEmailDomains` (a present `email_verified` must be true) and `RequiredClaims` (for example a group or role); refusals are audited. Subjects are namespaced as `<provider>:<id>`. Register `<issuer>/signin/<name>` as the redirect URI at the provider. In Development only, `Neti:Auth:DevSignIn` adds a passphrase sign-in for local testing.

### Clients

An MCP client gets its `client_id` in one of three ways:

1. **Configured** under `Neti:Auth:Clients`: machine clients (`client_credentials`) and anything you want pinned. Only a SHA-256 hash of a secret is kept.
2. **Client ID Metadata Document**: the `client_id` is an https URL the client's vendor hosts. Neti fetches it only from `AllowedHosts`, over https, from public addresses only, without following redirects, and caches the result.
3. **Dynamic registration** at `/register` (RFC 7591): accepted only for allowlisted redirect URIs (or loopback, for desktop tools) or with the initial access token; unused registrations expire after 30 days.

Clients from 2 and 3 always get a consent screen naming the app and where it redirects; approval is remembered per user and client for 90 days. Configured clients skip it unless `RequireConsent` is set.

### Endpoints

- `GET /authorize`: PKCE S256 required, exact redirect URI match, single-use codes valid for a minute, `iss` in the response.
- `POST /token`: `authorization_code`, `refresh_token` (rotated on every use; replaying a spent one revokes the whole family on every node) and `client_credentials`.
- `POST /revoke` (RFC 7009): always 200; only revokes tokens issued to the calling client; a refresh token revokes its family.
- `POST /register` (when enabled).
- `/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource` (also at `…/mcp`).

Access tokens last an hour, refresh tokens 30 days unused, and a sign-in at most 90 days. The endpoints are rate limited per IP (`/register` more tightly) and every decision is audited. Neti refuses to start with an unsafe configuration: open registration, metadata documents with no allowed hosts, multi-tenant Entra without allowed tenants, or the dev sign-in outside Development.

## Messaging and Redis

Modules talk through Wolverine. Handlers are public types in the module that owns them, and their code is generated ahead of time into `src/Neti.Host/Internal/Generated`: run `scripts/wolverine-codegen.sh` after adding or changing a handler (CI fails when it is stale).

Redis is optional for a single node and required for more than one (7.2 or later). With `ConnectionStrings:Redis` set, one shared connection backs:

- HybridCache's second-level cache
- the access-token grant store
- broadcast messages: anything implementing `IBroadcastMessage` goes to the `neti:broadcast` stream, and every node reads it through its own consumer group. A token revoked on one node stops working on all of them at once.

`/ready` reports unhealthy while Redis is unreachable.

## Run

```bash
cp .env.example .env
docker compose up --build
```

- `GET /admin`: the admin interface
- `GET /health`, `GET /ready`
- `GET /.well-known/oauth-protected-resource` (RFC 9728)
- `POST /token`, `POST /revoke`: OAuth 2.1 (below)
- `POST /mcp`: needs a bearer token with the `mcp` scope

`Neti:Auth:Issuer` is required and must be https unless it is a loopback address; startup fails otherwise.

## Build

```bash
dotnet build Neti.slnx
```

Analyzers run at `All` with warnings as errors, and package versions are central (`Directory.Packages.props`) with lock files.

## License

See [LICENSE](LICENSE).
