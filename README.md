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
    Neti.Modules.Audit/           audit store, downloads, exporters and destinations (+ .Contracts)
    Neti.Modules.Auth/            OAuth 2.1 authorization server, upstream sign-in, admin and account sign-in, first-time setup (+ .Contracts)
    Neti.Modules.Connections/     users' own accounts on backend servers: OAuth client, encrypted token vault (+ .Contracts)
    Neti.Modules.Gateway/         the /mcp endpoint; routes to registered servers, audits every call
    Neti.Modules.PromptSecurity/  scans tool arguments, results and descriptions for prompt injection (+ .Contracts)
    Neti.Modules.Registry/        MCP servers in Postgres, changed by audited commands (+ .Contracts)
    Neti.Modules.Access/          people, access groups, who may use each server and which tools it offers (+ .Contracts)
```

A module depends on `Neti.Abstractions`, `Neti.Persistence` and other modules' `.Contracts` projects only, never on another module itself. A new module implements `INetiModule` and is added to `NetiModules.All` in the host.

Modules talk to each other only through Wolverine messages, so any module can later move to its own process behind a transport:

- **Contracts hold messages, not interfaces.** A `.Contracts` project has commands, queries with their reply records (for example `ListServers` replies `McpServerList`) and integration events. Services stay inside the module that implements them.
- **Questions are queries.** A module asks another with `InvokeAsync<TReply>(query)`, usually through a small client class of its own (for example `Gateway/Peers/`).
- **Changes are audited automatically, in their own transaction.** A command that changes something implements `IAuditedCommand` (its audit action and actor). Its handler takes the module's DbContext, so Wolverine wraps it in a transaction. It records what happened on `AuditScope`: `Changed(target, reason)`, `Refused(reason)`, `Denied(reason)` or `Unchanged()`, and it publishes its change event through `IMessageContext`. After the handler, `AuditMiddleware` publishes the audit entry; Wolverine then saves, commits the data, the entry and the events together, and delivers them through its outbox. A refusal discards the handler's pending changes. Code outside Wolverine handlers, such as HTTP endpoints, uses `ModuleOutbox.SaveAsync` for the same guarantee. Wolverine keeps its inbox and outbox in the `wolverine` schema.
- **Hot paths keep local copies.** The gateway decides each call from its own copy of the access rules (`Gateway/Peers/AccessRules.cs`), refreshed when an `AccessChanged` event arrives, rather than asking Access on every call.
- **Audit is an event.** Audit entries travel as `AuditRecorded` on a durable, sequential, batched queue that the Audit module stores. Events with no data change, such as sign-ins, denials and tool calls, go through `IAuditWriter`.

Inside a module, code is organised in vertical slices. Each use case is one file (or, for a larger one, one folder) under `Features/` holding everything it needs: its endpoint mapping or Wolverine handler, validation and logic. For example `Registry/Features/CreateServer.cs`, `Connections/Features/StartConnect.cs`, `Gateway/Features/CallTool.cs`. A slice that serves HTTP maps its own routes with a static `Map`, and the module's `MapEndpoints` only lists its slices. Code that several slices share sits in a named folder beside `Features/` (`Persistence/`, `Upstream/`, `Sessions/`, `Tokens/` and so on), never in a slice. Add a use case as a new slice rather than growing a shared class.

## Admin interface

`/admin` is a Blazor Interactive Server app with MudBlazor: a dashboard, MCP servers (add, edit, enable or disable, delete, choose how each authenticates) and the audit log. Every page and the `/_blazor` circuit require an administrator; the circuit uses WebSockets only, so multiple nodes need no sticky sessions.

Administrators sign in at `/admin/signin` through the configured providers. Neti applies the provider's allow rules and admits owners and anyone holding a role, with an admin cookie that lasts at most 8 hours. Sign-ins, refusals and every change are audited. `Neti:Admin:Enabled=false` leaves the interface out of a deployment.

### Roles and permissions

Every admin page action, admin endpoint and Neti tool requires a permission, grouped by category: audit (`audit.read`, `audit.download`, `audit.destinations.manage`), prompt security (`security.read`, `security.detections.read`, `security.detections.triage`, `security.settings.manage`), MCP servers (`servers.read`, `servers.manage`, `servers.reconnect`), access (`access.read`, `access.manage`) and roles (`roles.read`, `roles.manage`).

- **Owners** are the people `Neti:Auth:Administrators` names (subjects or claim rules). They hold every permission and can't be changed in the interface, so nobody can be locked out. The Roles page lists them for anyone with `roles.read`.
- **First-time setup.** While Neti has no owner, it prints a one-time setup code in its log at start (or uses `Neti:Setup:Code`). Open `/admin/setup`, enter the code, then sign in: that person becomes the owner (`access.owner.claimed`) and the code is used up. Codes are stored hashed, expire after 24 hours, allow 10 wrong attempts and are replaced on restart. Owners named in configuration skip setup. A short checklist on the dashboard then covers who can sign in, the first MCP server and the prompt security mode.
- **Roles** are managed on the admin **Roles** page: a name, a set of permissions, and holders, either listed people or anyone whose sign-in carries a matching claim. A role with `roles.manage` can grant anything, so give it sparingly.
- Permissions are checked on every request and action, not baked into the cookie or token, so changing or deleting a role applies to open sessions within seconds. Role changes are audited (`access.role.*`).
- **Fresh sign-in for high-impact changes.** Making or removing an owner, changing or deleting a role, ending someone's sign-ins or revoking their access, changing sign-in providers, adding or deleting a server, and weakening approvals or prompt security need a sign-in from the last 10 minutes (`Neti:Admin:FreshSignInWindow`). Otherwise Neti asks the person to sign in again, telling the identity provider to ask for their credentials even if they have a session there, and brings them back to the same page.

### Neti's own tools

People whose roles allow it also get Neti's own read-only tools through `/mcp`, as `neti__<tool>`: `search_audit` and `audit_summary` (who did what, and counts by person, tool or outcome), `destination_status`, `list_servers` and `list_tools`, `security_status`, `list_detections` and `get_detection`, `list_people` and `list_groups`. Each requires the permission its admin page does. Detection excerpts appear only with `security.detections.read`. Calls are audited like any tool call, and a call without the permission is refused as `permission_missing`. Results are labelled as recorded data rather than put through prompt security, which would turn every look at a detection into a new one. Nothing that changes Neti is exposed as a tool: that stays in the admin interface.

## Access

A new server is open to nobody until an administrator chooses who may use it, on each server's **Access** dialog (the dialog opens straight after adding a server). Groups are managed on the admin **Access** page:

- **Access groups.** A group's members are listed people, or anyone whose identity provider sends a matching claim (for example `groups = <Entra group id>`). Neti records each person and the claims named by the provider's `GroupClaims` (default `groups` and `roles`) at every sign-in, so a change at the provider applies from the person's next sign-in. A change in Neti applies within seconds.
- **Who can use a server.** Nobody yet, only members of chosen groups, or everyone who can sign in. Other people don't see its tools, and their calls are refused and audited as `Denied` (`server_not_allowed`). A group that is a server's only group can't be deleted, so a server is never opened by accident.
- **Which tools a server offers.** In *allow all* mode, every tool is offered unless switched off. In *allowlist* mode, only tools switched on are offered, so a tool a server adds later stays hidden until an administrator approves it. Neti records each server's tools as clients list them. Calls to a tool that isn't offered are refused and audited (`tool_not_offered`).

- **What clients see of a tool.** An administrator can give a tool a different title or description, or set its read-only and destructive hints, which clients use to decide when to ask before running it. Replacing a description also replaces anything a server hid in it. A tool can be retired: it is hidden, and a call to it is answered with the administrator's note (audited as `tool_retired`) without reaching the server.

Every change is audited (`access.*`), and connected clients are told their tool list changed.

## Gateway behaviour

- **Progress.** A client that sends `_meta.progressToken` on `tools/call` receives the server's progress notifications under its own token. The server is given a token of Neti's own, so clients sharing a connection never see each other's progress.
- **Timeouts.** A call with no answer within `Neti:Gateway:ToolCallTimeout` (5 minutes) returns an error saying its outcome is unknown, so the model checks before repeating a tool that changes anything. A client's `notifications/cancelled` cancels the call on the server.
- **Rate limit.** Each user may make `Neti:Gateway:RequestsPerMinute` (600) requests a minute to `/mcp`, in bursts up to the same number; `0` turns it off. Refusals are 429 with `Retry-After`, audited as `mcp.rate_limited` at most once a minute per user.
- **Title and instructions.** `Neti:Gateway:Title` (up to 80 characters) and `Neti:Gateway:Instructions` (up to 1500) are sent to every client at initialize. Models read the instructions, so put no secrets or client data in them.
- **Lean endpoint.** `/mcp/lean` serves the same tools as four: `search_tools`, `describe_tool`, `call_tool` (read-only tools only) and `call_write_tool`. It suits clients that load every tool definition up front. Calls run the real tool through the same access rules, prompt security and audit, under the real tool's name. Client-side approval rules keyed on tool names see only the four, so point only clients that need it at this endpoint.
- **Health.** The MCP servers page and the dashboard read each server's health from the last hour of the audit trail, so every node agrees and a restart forgets nothing: a server is failing when its latest call failed because the server didn't answer (`server_unavailable` or `server_timeout`), not because a tool returned an error. **Reconnect** asks first, then closes every node's connections to the server (audited as `gateway.server.reconnect`).

## Audit trail

Every MCP tool call, sign-in, token decision and admin change is written to the `audit` schema in Postgres, the system of record, and browsable on the admin Audit log page.

Each event records the client address of the request behind it (`client_ip`), as Neti sees it after trusted proxy headers (`Neti:ForwardedHeaders:KnownProxies` and `KnownNetworks`). When an AI client's connector runs in its vendor's cloud, as the hosted connectors in Claude, ChatGPT and Copilot do, tool calls arrive from the vendor's servers and carry their address, not the person's. Sign-ins and admin changes still come from the person's own browser.

The Audit log page downloads the events matching its filters (action, who, target, outcome, date range) as CSV or JSON Lines, oldest first. CSV cells that a spreadsheet would run as a formula are prefixed with `'`. Each download is itself audited (`audit.downloaded`).

The `audit.events` table is append-only: a database trigger refuses any update, a truncate, and deleting an event younger than 30 days. `Neti:Audit:RetentionDays` (0, keep forever; otherwise at least 30) deletes older events hourly, keeping any an enabled exporter or destination hasn't delivered yet (`audit.purged`). The table's owner can still drop the trigger; run Neti as a role that doesn't own the `audit` schema to take that out of its reach. The Audit log page shows the trail's size and age.

### Destinations

Administrators add destinations on the Audit log page, with no restart:

- **Webhook:** each batch (up to 100 events) is POSTed as `{"source":"neti","delivery":"<id>","events":[...]}`. With a signing secret, generated in the page and shown once, every request carries `X-Neti-Timestamp` and `X-Neti-Signature: sha256=<hex>`, the HMAC-SHA256 of `<timestamp>.<body>`. Receivers should check it and reject old timestamps. Redirects are not followed.
- **OpenTelemetry:** OTLP/HTTP to a collector, the same format as the `otlp` exporter below. Through a collector this reaches Elastic, Splunk, Sentinel, Datadog, Grafana and most SIEMs.

Each destination can add request headers (for example `Authorization`), be limited to action prefixes (for example `promptsecurity`), be paused, and on creation also send the history already recorded. Secrets and headers are stored encrypted (`Neti:Secrets:Keys`) and never shown again. **Test** sends one `audit.destination.test` event. Changes are audited (`audit.destination.*`) and reach every node within seconds. The page shows each destination's backlog, last delivery and last error. Delivery works like the configured exporters: in order, at least once, and resumed after outages. Receivers should ignore repeated event ids.

### Configured exporters

Exporters under `Neti:Audit:Exports` ship it onward:

- `otlp`: OpenTelemetry logs over OTLP/HTTP (JSON, gzip) to a collector or any OTLP endpoint. The endpoint and headers default to the standard `OTEL_EXPORTER_OTLP_*` variables; a custom CA and mutual TLS are supported. Each event is one log record: the JSON event is the body, and the fields are attributes (`event.name=neti.audit`, `user.id`, `user.name`, `neti.audit.*`).
- `file`: JSON Lines, rotated by size, fsynced per batch.
- `stdout`: JSON Lines with `"log_type":"neti.audit"`, for container log pipelines.

Delivery is at least once and in order. Each exporter keeps a checkpoint in the database and advances it only when a batch is accepted (a 2xx answer for OTLP), so destination outages and restarts lose nothing. Events are read in id order; where an id is missing because another node's insert hasn't committed yet, the exporter waits up to a minute for it before treating it as a rolled-back insert. With several nodes, one node per exporter does the shipping: it holds a lease on the checkpoint, renewed as it works, and another node takes over within 30 seconds if it stops; a file exporter therefore writes on whichever node leads. The Audit log page lists them next to the destinations added there.

## Database

Neti runs at one of three levels, chosen by which connection strings are set:

| Level | Settings | For |
|---|---|---|
| Memory | neither | Trying Neti out on one node. Nothing is kept: servers, access, approvals, audit and setup are lost when Neti stops, and the admin says so. |
| Postgres | `ConnectionStrings:Postgres` | One node, with everything kept. |
| Postgres and Redis | both | Several nodes behind a load balancer. |

Memory mode keeps its data in a throwaway SQLite database in the temp folder, created empty at every start and removed on shutdown.

At startup Neti waits for Postgres, retrying with backoff for up to `Neti:Database:StartupTimeout` (five minutes by default) before giving up, so a database that is still starting doesn't stop it. If a configured Postgres or Redis becomes unreachable while Neti runs, Neti stays up and does not fall back to memory: calls that need the store fail with an error, `/ready` reports unhealthy, and Neti carries on by itself when the store is back. Falling back would forget revoked sign-ins and lose audit events and approvals.

With Postgres, each module owns a schema (`registry`, `audit`, `connections`) with its own EF Core migrations, kept in the module under `Persistence/Migrations`. Development applies them at startup; deployments run `Neti migrate` as a job first (the Compose file does). Add a migration with:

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

- `oidc`: any OpenID Connect provider, by issuer URL.
- `oauth2`: a plain OAuth2 provider with no ID token; the userinfo JSON supplies the identity.

With several providers Neti shows a chooser. Each provider can restrict who signs in with `AllowedEmailDomains` (a present `email_verified` must be true) and `RequiredClaims` (for example a group or role); refusals are audited. Subjects are namespaced as `<provider>:<id>`. Register `<issuer>/signin/<name>` as the redirect URI at the provider. In Development only, `Neti:Auth:DevSignIn` adds a passphrase sign-in for local testing.

Microsoft Entra ID is an `oidc` provider with `Authority` `https://login.microsoftonline.com/<tenant id>/v2.0` and `SubjectClaim` `oid` (Entra's `sub` differs per app registration). Entra sends group object IDs; to show their names in setup and the admin, and to pick groups by name, give the app registration the Microsoft Graph application permission `GroupMember.Read.All` with admin consent. Neti calls Graph as the app with the provider's client secret; sign-in itself doesn't change. For any work account use the `organizations` authority: its discovery publishes a `{tenantid}` issuer template, which Neti resolves with each token's `tid`, and only when the provider has a `RequiredClaims` rule on `tid` listing the allowed tenants.

`docker compose --profile mock-auth up mock-oauth2` starts [mock-oauth2-server](https://github.com/navikt/mock-oauth2-server) on `http://localhost:8090` for a Neti running on the host. Each path segment is an issuer (`http://localhost:8090/<tenant>`), its tokens carry that segment as `tid`, and its login page takes any username and extra claims such as `oid` or `groups`.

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

Access tokens last an hour, refresh tokens 30 days unused, and a sign-in at most 90 days. The endpoints are rate limited per address, or per person once signed in (`/register` more tightly), and every decision is audited. Neti refuses to start with an unsafe configuration: open registration, metadata documents with no allowed hosts, or the dev sign-in outside Development. A multi-tenant issuer without a `tid` rule refuses every sign-in.

Many people can share one address: an office or VPN's way out to the internet, or the servers of an AI vendor whose hosted connectors call Neti on behalf of all their users. List those under `Neti:RateLimits:SharedNetworks` as CIDR ranges and their per-address limits are multiplied by `Neti:RateLimits:SharedMultiplier` (10 by default). Vendors that host connectors generally publish the address ranges they call from; add the ones for the clients your people use. An entry that isn't a valid range stops Neti at startup.

## How Neti authenticates to backend servers

Each registered server has one of three modes, set in the admin interface:

- **None (shared):** no credentials; one session shared by every user.
- **API key (shared):** one key, sent in a header of the administrator's choosing (`Authorization: Bearer …`, `X-API-Key: …`) on every call; one session shared by every user, who all act as the key's owner. The key is encrypted with `Neti:Secrets:Keys`, never shown again, sent only to the server's own origin without following redirects, and has to be entered again when the server's address moves to another host.
- **OAuth, per user:** every call runs as the person making it; see below.

## Backend servers that act as the user

A server whose authentication is **OAuth, per user** runs every call as the person making it, with their own account on that server. Neti never forwards its own tokens. Instead it is an OAuth client of each such server's authorization server, whichever provider that is, and holds a separate grant for every user and server.

- **Discovery.** Neti finds the authorization server from the server's 401 challenge and protected resource metadata (RFC 9728), then the authorization server's metadata (RFC 8414 or OpenID discovery). PKCE S256 is required. The backend names the authorization server, so Neti reaches authorization servers only at public addresses unless `Neti:Connections:AllowPrivateAuthorizationServers` is set (an internal identity provider, or local testing), never follows redirects, and bounds every response.
- **Allowlist.** `Neti:Connections:AllowedAuthorizationServers` lists the only issuers any backend may send users to, for example your Entra tenant (`https://login.microsoftonline.com/<tenant id>/v2.0`). Neti then reads each one's metadata from the trusted issuer itself, so a backend cannot bounce a sign-in to another authorization server or take its code. Unset, every authorization server is accepted.
- **Pinning.** An administrator can set the server's **authorization server** (issuer); Neti then refuses any other. It is required with a client id, so the client secret and users' codes go only to that issuer, and changing the client id or issuer drops the stored secret.
- **Client identity.** Neti uses a client id the administrator set on the server; otherwise its client metadata document at `<issuer>/account/connections/<server>/client.json` (only for a public https Neti, and only with authorization servers that return `iss`); otherwise dynamic registration (RFC 7591), kept per server. Each server has its own redirect URI, `<issuer>/account/connections/<server>/callback`: register that one for a configured client id.
- **Connecting.** Until a user connects, the server's tools show as a single `<server>__connect` tool, and any call returns a link to `<issuer>/account/connections/<server>/connect`. The link signs the person in to Neti in their browser (`/account/signin`, the same providers and allow rules) and connects whoever is signed in there, so a forwarded link cannot attach someone else's account. The flow is authorization code with PKCE, `state` in a per-server cookie, the `resource` indicator (RFC 8707) and the `iss` check (RFC 9207). `/account/connections` lists a person's connections and disconnects them, revoking the grant where the server supports it. These pages are rate limited per IP, and their forms need an antiforgery token.
- **Tokens.** Access and refresh tokens are encrypted with AES-256-GCM, bound to their user and server, and stored in the `connections` schema. Keys come from `Neti:Secrets:Keys` (generate with `openssl rand -base64 32`; the first key encrypts, all of them decrypt, so rotate by adding a new key first). Keep the keys out of the database and its backups. Tokens are refreshed shortly before expiry, or after a 401, under a row lock so nodes never spend a refresh token twice. A refused refresh marks the connection for reconnecting, and the user gets the link again.
- **Sessions.** Each user gets their own session with each such server, closed after `Neti:Gateway:UserSessionIdleTimeout` (10 minutes) unused. A session never follows redirects and sends the user's token only to the server's own origin. Connecting, disconnecting, server changes and deletions reach every node, and grants of a deleted or moved server are removed.

Registering a server is trusting it with the calls it receives. Without the allowlist, a server that is itself hostile could still bounce a user to another authorization server they use, unless that one returns `iss`; set the allowlist to rule that out. Connects, refusals, registrations, failed refreshes and disconnects are all audited. Clients that support URL elicitation (MCP 2025-11-25) receive the link as an elicitation; others get it in the tool result.

Clients that open a session with `initialize` (protocol 2025-11-25 and earlier, which includes Claude Desktop) keep a session with the gateway, and when the user connects or disconnects a server, or an administrator changes the server list, the gateway sends their sessions `notifications/tools/list_changed`. Clients that act on it show the new tools straight away; Claude Desktop through `mcp-remote` doesn't yet, so its users restart the app or start a new chat after connecting a server or after an administrator adds one. Clients on the stateless 2026-07-28 revision are served without a session. With Redis configured, a session can continue on another node, but only for the user who opened it.

## Approvals

High-impact tool calls, such as mass changes, bulk deletions or scripts across many machines, can wait for a person before they run. Approvals are managed under **Approvals** in the admin interface.

- **Assessment.** A risk level the server declares for a tool (`risk`, `impact` or `io.neti/risk` in the tool's `_meta`: low, medium, high) is used first. Otherwise Neti assesses the call itself, offline and deterministically:
  - the tool's destructive and read-only hints, including an administrator's override: a destructive tool is high risk, so its calls are only ever approved once;
  - verbs in its name (delete, remove, purge, reset, disable…);
  - how many items its arguments name, against configurable bulk thresholds;
  - whether the call targets everything (`*`, `all`, `allDevices: true`);
  - what any script in its arguments does: destructive cmdlets or commands, run in a loop or on remote machines, or SQL that changes every row.

  Each request records the reasons in plain words. Per-tool rules can always ask, always need a second person, or never ask.
- **Who agrees.** By default medium risk is confirmed by the requester and high risk needs a second person with `approvals.decide`; nobody can approve their own request.
  - **Requester confirms:** the requester's AI client shows a confirm button through MCP form elicitation. A client that can't show a form gets a link to `/account/approvals/<id>`, through URL elicitation or in the tool's answer. Claude Desktop doesn't offer forms yet (through `mcp-remote` it declares no elicitation support), so its users always get the link, and the optional "why you need it" prompt for second-person requests doesn't appear there; approvers are notified straight away. With a link, the person opens it, confirms (Neti asks them to sign in again if their last sign-in is over 10 minutes old), then asks the AI to run the call again; the retry uses the confirmation.
  - **Second person approves:** the call is held for a few minutes (180 seconds by default), with progress notifications. If nobody decides in that time, the AI is told to run exactly the same call again once it's approved.
- **Approvals are exact and single-use.** An approval is bound to the person, server, tool and exact arguments. It runs the call once and must be used within an hour of being granted (configurable); a request waits up to 24 hours for a decision. The tool-call audit entry names the approval it used.
- **Once or always.** Approvers choose Approve once (this call, with exactly these arguments), Always allow for this person, or Always allow for everyone (which needs Manage approvals). A standing approval covers the tool on that server whatever its arguments, lasts until revoked under Policy → Standing approvals, and every call it covers is still assessed, recorded in History as covered, and audited. Requesters' own confirmations are always once.
- **Guard rails.** A held call whose arguments are over 64 KB is refused, since nobody could review it; each person can have at most 20 requests waiting; a request made under an easier policy can't be confirmed once the policy needs a second person. Confirming in the browser needs a sign-in from the last 10 minutes. Values under secret-looking keys (password, token, secret, API key) are hidden in what's stored and shown; the approval still covers the original. Call arguments are shown to approvers and to people with Approvals: See call arguments; Approvals: See approvals alone shows requests without them. A webhook's full URL is stored encrypted, like channel secrets, and only its scheme and host are shown. Every confirmation, decision, use, revocation, withdrawal and expiry is audited.
- **Modes.** *Off*, *Monitor* (the default) and *Enforce*. Monitor records what would have needed approval without holding anything.
- **Notifications.** Approvers are notified on every enabled channel, each retried on its own:
  - email through SMTP;
  - email from a Microsoft 365 mailbox through Microsoft Graph (the app registration needs the `Mail.Send` application permission);
  - a signed webhook (`X-Neti-Signature: sha256=<HMAC-SHA256 of "<X-Neti-Timestamp>.<body>">`);
  - an Adaptive Card to a Microsoft Teams workflow.

  Webhook, Graph and Teams traffic only reaches public addresses unless `Neti:Approvals:AllowPrivateNotificationTargets` is true. The SMTP server must also be at a public address unless `Neti:Approvals:AllowPrivateSmtpHost` is true, for an internal mail relay; Neti connects to the address it checked, and reports SMTP failures in fixed words rather than the server's own text.

  To verify a webhook, recompute the HMAC-SHA256 of the `X-Neti-Timestamp` value, a `.`, and the raw request body, keyed with the signing secret, and compare it with the signature in constant time. Reject timestamps more than 5 minutes old, and ignore a notice whose `id` you have already handled, since a failed delivery is retried.

  Stored secrets (SMTP password, Graph client secret, webhook signing secret, Teams `sig=`) are only kept while the channel points at the same server and account; changing the SMTP host, port, security or username, the Graph tenant or application, or the webhook or Teams address means entering the secret again. Webhook URLs are shown back only as their address, since their path and query often hold a key. Failures that retrying can't fix (refused sign-in, a 4xx answer, settings that need editing) are not retried, and errors never quote the receiver's response.

Every request, confirmation, decision and policy change is audited (`approval.*`).

## Prompt security

The gateway scans what passes through it for prompt injection: tool arguments on the way to a server, tool results on the way back, and the tool descriptions servers publish. Administrators run it from **Prompt security** in the admin UI.

- **Modes.** Off scans nothing. Monitor records detections and changes nothing (the default on a new install, so you can see what the rules catch first); the admin UI shows them as "would block" or "would redact", and switching to Enforce shows how many recent detections that would have acted on. Enforce applies each rule's action. Each server can have its own mode, which wins over the gateway's. Weakening a mode needs a reason, recorded with the person's name.
- **Rules.** Six built-in rules: instruction override, hidden text (zero-width, bidirectional and tag characters, terminal escapes, HTML comments addressed to the model), cross-tool instructions, exfiltration links, secrets in arguments, and role-play jailbreaks. Each can be switched off, and its severity and action (Log, Redact or Block) changed. Redact replaces the match with `[redacted by Neti: <rule>]` before the model or server sees it; Block refuses the call and tells the client why, and a tool whose description is blocked is left out of the tool list.
- **Custom rules.** Administrators can add up to 100 of their own: a list of phrases or a regular expression, both ignoring case, with the same checks, severity, action and credential masking as the built-in rules. Expressions run on .NET's non-backtracking engine, so a pattern can't take more than linear time (lookarounds and backreferences are refused), and each rule can be tried on sample text before it is saved. Detections keep the rule's name, so they still read correctly after a rule is renamed or deleted.
- **Fail mode.** If the scanner itself fails on a call under Enforce, the call is refused unless the fail mode is set to let calls through, which needs a reason. Each failure is audited (`promptsecurity.scan.failed`).
- **Detections.** Every match is recorded with who made the call, through which client (the name the MCP client gave when it opened its session, and its OAuth client id) and tool, what the rule said and what actually happened, in the `prompt_security` schema. Credential matches are masked before they are stored. Detections are triaged (open, reviewed, false positive) and kept for `Neti:PromptSecurity:DetectionRetention` (90 days). A changed tool description is recorded once a day, not on every listing.
- **Exceptions.** An administrator can let one rule ignore one exact text on one server for up to a year, with a reason. Credentials can't be excepted.
- **Performance.** The policy lives in memory on every node and is reloaded on every node when it changes, so a scan never reads the database. Detections and scan counts are written in the background. The admin page shows each node's p95 scan time.

Settings changes, exceptions and triage are audited (`promptsecurity.*`), and every detection is also an audit event (`promptsecurity.detection`), so they reach the audit export too.

## Messaging and Redis

Modules talk through Wolverine. Handlers are public types in the module that owns them, and their code is generated ahead of time into `src/Neti.Host/Internal/Generated`: run `scripts/wolverine-codegen.sh` after adding or changing a handler (CI fails when it is stale).

Redis is optional for a single node and required for more than one (7.2 or later). With `ConnectionStrings:Redis` set, one shared connection backs:

- HybridCache's second-level cache
- the access-token grant store
- broadcast messages: anything implementing `IBroadcastMessage` goes to the `neti:broadcast` stream, and every node reads it through its own consumer group. A token revoked on one node stops working on all of them at once.

`/ready` reports unhealthy while Redis is unreachable.

## Security

Neti's defaults favour getting started. [docs/security.md](docs/security.md) covers hosting it at higher levels of security, from an internet-facing gateway with the defaults to one that only answers inside your network, with a checklist and the settings for each. `Neti:Security:Level` names the level you're aiming for and, at Hardened, shortens token and session lifetimes by default; owners see a **Security posture** panel on the dashboard that checks it.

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

Neti also reads a `.env` file at startup, from its working directory or the nearest parent folder that has one, for any setting not already in the environment. Running Neti from inside a checkout therefore picks up the checkout's `.env`; to test a clean install, start it from a folder outside the checkout or set every setting explicitly.

## Build

```bash
dotnet build Neti.slnx
```

Analyzers run at `All` with warnings as errors, and package versions are central (`Directory.Packages.props`) with lock files.

Restart a running Neti after rebuilding: the build replaces the compressed copies of the admin's stylesheets and scripts that the running process indexed at startup, so browsers get a 404 for them and the admin looks unstyled until it restarts.

## License

See [LICENSE](LICENSE).
