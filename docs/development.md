# Development

How Neti's code is organised and the rules it follows. For running Neti, start with [getting-started.md](getting-started.md).

## Layout

A modular monolith on .NET 11. Each module is its own project and depends only on `Neti.Abstractions`, never on another module; `Neti.Host` composes them.

```
src/
  Neti.Abstractions/              contracts shared by all modules (INetiModule, audit, claims, policy names)
  Neti.Persistence/               EF Core building block: one schema and migration history per module; Postgres, or SQLite in memory mode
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
    Neti.Modules.Approvals/       risk assessment, held calls, approvals and notifications (+ .Contracts)
  Neti.Web/                       Razor components for server-rendered pages and email bodies, and their stylesheet
```

A module depends on `Neti.Abstractions`, `Neti.Persistence` and other modules' `.Contracts` projects only, never on another module itself. A new module implements `INetiModule` and is added to `NetiModules.All` in the host.

Modules talk to each other only through Wolverine messages, so any module can later move to its own process behind a transport:

- **Contracts hold messages, not interfaces.** A `.Contracts` project has commands, queries with their reply records (for example `ListServers` replies `McpServerList`) and integration events. Services stay inside the module that implements them.
- **Questions are queries.** A module asks another with `InvokeAsync<TReply>(query)`, usually through a small client class of its own (for example `Gateway/Peers/`).
- **Changes are audited automatically, in their own transaction.** A command that changes something implements `IAuditedCommand` (its audit action and actor). Its handler takes the module's DbContext, so Wolverine wraps it in a transaction. It records what happened on `AuditScope`: `Changed(target, reason)`, `Refused(reason)`, `Denied(reason)` or `Unchanged()`, and it publishes its change event through `IMessageContext`. After the handler, `AuditMiddleware` publishes the audit entry; Wolverine then saves, commits the data, the entry and the events together, and delivers them through its outbox. A refusal discards the handler's pending changes. Code outside Wolverine handlers, such as HTTP endpoints, uses `ModuleOutbox.SaveAsync` for the same guarantee. Wolverine keeps its inbox and outbox in the `wolverine` schema.
- **Hot paths keep local copies.** The gateway decides each call from its own copy of the access rules (`Gateway/Peers/AccessRules.cs`), refreshed when an `AccessChanged` event arrives, rather than asking Access on every call.
- **Audit is an event.** Audit entries travel as `AuditRecorded` on a durable, sequential, batched queue that the Audit module stores. Events with no data change, such as sign-ins, denials and tool calls, go through `IAuditWriter`.

Inside a module, code is organised in vertical slices. Each use case is one file (or, for a larger one, one folder) under `Features/` holding everything it needs: its endpoint mapping or Wolverine handler, validation and logic. For example `Registry/Features/CreateServer.cs`, `Connections/Features/StartConnect.cs`, `Gateway/Features/CallTool.cs`. A slice that serves HTTP maps its own routes with a static `Map`, and the module's `MapEndpoints` only lists its slices. Code that several slices share sits in a named folder beside `Features/` (`Persistence/`, `Upstream/`, `Sessions/`, `Tokens/` and so on), never in a slice. Add a use case as a new slice rather than growing a shared class.

## Rules the code follows

- **Modules talk only through messages.** No module references another module's types beyond its `.Contracts` project, and contracts hold messages, never interfaces.
- **No raw SQL.** Data access goes through EF Core, including bulk updates (`ExecuteUpdate`, `ExecuteDelete`) and the leases that coordinate nodes. Only migrations contain SQL.
- **No HTML in strings.** Server-rendered pages and email bodies are Razor components (`Neti.Web` and each module's `Pages/`), rendered with `RazorComponentResult` or `HtmlRenderer`. Pages load their stylesheet from a file, so their content security policy allows no inline styles.
- **Analyzers are strict.** They run at `All` with warnings as errors, and package versions are central (`Directory.Packages.props`) with lock files.

## Build

```bash
dotnet build Neti.slnx
```

After changing a Wolverine handler's signature, regenerate the handler code and commit the result; CI fails when it is stale:

```bash
scripts/wolverine-codegen.sh
```

A schema change is a migration in the module that owns the table:

```bash
M=src/Modules/Neti.Modules.<Module>
dotnet dotnet-ef migrations add <Name> -p $M -s $M -o Persistence/Migrations --namespace Neti.Modules.<Module>.Persistence.Migrations
```

Restart a running Neti after rebuilding: the build replaces the compressed copies of the admin's stylesheets and scripts that the running process indexed at startup, so browsers get a 404 for them and the admin looks unstyled until it restarts.

## Running locally

Run Neti from source in the `Development` environment. Its settings come from `dotnet user-secrets` on the `src/Neti.Host` project, kept in your user profile outside the checkout, so no settings file sits in the repository. Neti reads user secrets only in `Development`.

```bash
dotnet user-secrets set "Neti:Auth:Issuer" "http://localhost:8080" --project src/Neti.Host
dotnet user-secrets set "Neti:Secrets:Keys:0:Id" "k1" --project src/Neti.Host
dotnet user-secrets set "Neti:Secrets:Keys:0:Key" "$(openssl rand -base64 32)" --project src/Neti.Host
dotnet user-secrets set "ConnectionStrings:Postgres" "Host=localhost;Database=neti;Username=neti;Password=<password>" --project src/Neti.Host
dotnet user-secrets list --project src/Neti.Host

dotnet run --project src/Neti.Host
```

User secrets use `:` in setting names where environment variables use `__`. Environment variables still override user secrets. `dotnet run` uses the `Neti` launch profile in `src/Neti.Host/Properties/launchSettings.json`, which sets `Development` and port 8080; `ASPNETCORE_ENVIRONMENT` can't come from user secrets, because it decides whether they load. Without `ConnectionStrings:Postgres`, Neti runs in memory mode; `Development` applies migrations at startup. Every setting is listed in [configuration.md](configuration.md).
