# Operations

This page covers running Neti after it is installed: how storage is chosen, database migrations, Redis and running several nodes, health checks, backups, upgrades, logging, running behind a reverse proxy, network allowlists, rate limits and the security level setting. For first installation, see [getting-started.md](getting-started.md). For hardening decisions, [security.md](security.md) is the reference; this page links to it rather than repeating it.

## Storage levels

Neti runs at one of three levels, chosen by which connection strings are set:

| Level | Settings | For |
|---|---|---|
| Memory | neither | Trying Neti out on one node. Nothing is kept. |
| Postgres | `ConnectionStrings:Postgres` | One node, with everything kept. |
| Postgres and Redis | `ConnectionStrings:Postgres` and `ConnectionStrings:Redis` | Several nodes behind a load balancer, or one node whose sign-ins should survive a restart of Neti. |

**Memory mode** keeps its data in a throwaway SQLite database in the temp folder, created empty at every start and removed on shutdown. Servers, access, approvals, the audit trail, sign-in providers added in the admin and the owner are lost when Neti stops, so first-time setup starts again after every restart. Neti logs a warning at start and the admin says it is in memory mode.

**What lives where.** Postgres holds everything Neti keeps for good. Sign-in state (AI clients' access and refresh tokens, authorization codes, consent decisions, clients registered at `/register`, "signed out everywhere" and revoked-sign-in markers) and the keys that protect Neti's cookies live in Redis when it is configured, and otherwise in Postgres:

| Storage | Sign-in state and cookie keys | Everything else |
|---|---|---|
| Memory mode | the Neti process; lost on restart | the throwaway SQLite database |
| Postgres | the `auth` schema (sign-in state) and the `dataprotection` schema (cookie keys); expired rows are removed every 15 minutes | Postgres |
| Postgres and Redis | Redis, with the cookie keys under `neti:dataprotection:keys` | Postgres |

Everything else in Postgres covers MCP servers, access groups, roles and owners, sign-in providers added in the admin and the people who have signed in, people's encrypted tokens for backend servers, approvals, prompt security, the audit trail, and messages between modules (the `wolverine` schema).

With Postgres alone, sign-ins and admin sessions survive a restart. With Redis, they survive a Neti restart but not a Redis restart without persistence; the bundled Compose file runs Redis with persistence turned off, so turn it on if people shouldn't have to sign in again after Redis restarts.

**When a store is unreachable.** At startup Neti waits for Postgres (see below). If Postgres or Redis becomes unreachable while Neti runs, Neti stays up and does not fall back to memory: calls that need the store fail with an error, `/ready` reports unhealthy, and Neti carries on by itself when the store is back. Falling back would forget revoked sign-ins and lose audit events and approvals.

## Database and migrations

Each module owns a Postgres schema with its own migrations: `access`, `approvals`, `audit`, `auth`, `connections`, `prompt_security` and `registry`. Messages between modules are kept in the `wolverine` schema, and the keys that protect Neti's cookies in the `dataprotection` schema.

Each node opens at most 40 connections: 20 for the modules and 20 for messages. Busy requests wait for a free one. To change it, add `Maximum Pool Size` to the connection string; it applies to each of the two, so keep twice that number times your nodes below the database's own limit.

### The `migrate` command

Outside Development, Neti never changes the database schema on its own. Run the `migrate` command as a one-off job before starting Neti, and again before starting each new version:

```bash
docker run --rm \
  -e ConnectionStrings__Postgres="Host=db;Database=neti;Username=neti;Password=..." \
  -e Neti__Auth__Issuer=https://neti.example.com \
  neti:local migrate
```

Give it the same settings as Neti. It waits for Postgres, applies every module's pending migrations in order, logs `Applying <n> migration(s) to <module>` for each, and exits. The Compose file runs it as the `migrate` service, and Neti starts only after it succeeds.

### Migrate-on-start

| Environment | What Neti does at start |
|---|---|
| Development (`ASPNETCORE_ENVIRONMENT=Development`) | waits for Postgres, then applies pending migrations |
| Memory mode | creates the tables in its throwaway database |
| Anything else, including the container image's default | waits for Postgres only; run `migrate` yourself |

### Waiting for Postgres at startup

Both Neti and `migrate` wait for Postgres before going further, retrying with a delay that starts at one second and doubles up to 30 seconds, logging `Postgres isn't answering yet` each time. They give up after `Neti:Database:StartupTimeout`, so a database that is still starting doesn't stop Neti.

| Setting | Default | What it does |
|---|---|---|
| `Neti:Database:StartupTimeout` | `00:05:00` (5 minutes) | How long to wait for Postgres at startup before failing. |

## Redis and running several nodes

Redis is optional for one node and required for more than one. Use Redis 7.2 or later. With `ConnectionStrings:Redis` set, one shared connection backs:

- the second-level cache;
- AI clients' tokens, consent decisions and registered clients, so every node sees them;
- the keys that protect Neti's cookies, so a cookie issued by one node works on every node;
- broadcast messages between nodes, on the `neti:broadcast` stream. A token revoked on one node stops working on all of them at once, and changes to servers, access and settings reach every node within seconds.

To run several nodes:

1. Point every node at the same Postgres database and the same Redis.
2. Give every node the same configuration, including the same `Neti:Auth:Issuer` and the same `Neti:Secrets:Keys`.
3. Run `migrate` once per release, not once per node.
4. Put the nodes behind a load balancer. No sticky sessions are needed: the admin interface's live connection uses WebSockets only, and an MCP session can continue on another node for the person who opened it.

During first-time setup, one node prints the setup code and the others log which node did.

`Neti:Admin:Enabled=false` leaves the admin interface out of a node, for example on nodes that serve only `/mcp` to the internet while admin nodes stay internal.

Background work that must run once, such as each configured audit exporter, is shared through leases in Postgres: one node does it and another takes over if that node stops. See [audit.md](audit.md).

## Health and readiness

| Endpoint | What it checks | Use it for |
|---|---|---|
| `GET /health` | Nothing beyond the process answering. Always `200 Healthy` while Neti runs. | Liveness: restart the container if it stops answering. |
| `GET /ready` | Postgres (3 second timeout) and Redis (2 second ping), whichever are configured. `200 Healthy`, or `503 Unhealthy` while either is unreachable. In memory mode there is nothing to check. | Readiness: take a node out of the load balancer while it can't reach its stores. |

Both answer without authentication and are never refused by the [network allowlists](#network-allowlists).

## Backups

**Back up:**

- **The Postgres database**, all schemas. It is the system of record: servers, access, roles, approvals, prompt security, sign-in providers added in the admin, people's encrypted backend tokens, and the audit trail.
- **Your configuration**: the environment variables, Compose files or Kubernetes manifests that set the issuer, identity providers, owners, clients and other settings.
- **`Neti:Secrets:Keys`** and the other secrets (with Docker Compose, the files in `secrets/`), separately from the database, in a secrets manager.

**Don't back up the keys with the database.** The keys decrypt the secrets stored in it. Anyone holding a database backup and the keys can read every API key, client secret and backend token in it. Store backups encrypted, and keep the keys in a secrets manager with their own access control.

**Redis needs no backup.** It holds short-lived sign-in state. Losing it signs everyone out of AI clients and the admin and account pages; they sign in again.

**If the keys are lost**, Neti can't read what they encrypted:

- identity providers added in the admin are left out of sign-in, with an error in the log, until their client secret is entered again;
- servers' API keys and client secrets must be entered again;
- people reconnect their accounts at backend servers;
- audit destination secrets and headers, and notification channel secrets, must be entered again.

**Rotating keys.** Add the new key first in the list and keep the old ones. The first key encrypts new values; every listed key decrypts. Values stay encrypted with the key that wrote them until they are saved again, so keep old keys listed unless you know every value they protected has been entered again.

```
Neti__Secrets__Keys__0__Id=k2
Neti__Secrets__Keys__0__Key=<new key>
Neti__Secrets__Keys__1__Id=k1
Neti__Secrets__Keys__1__Key=<old key>
```

A key `Id` is 1 to 16 letters or digits and must be unique. A malformed key stops Neti at startup.

## Upgrading

1. Read the release notes for the new version.
2. Back up Postgres.
3. Build or pull the new image.
4. Run `migrate` with the new image.
5. Replace the Neti containers with the new image. When stopping, Neti allows up to 30 seconds for work in progress to finish.
6. Check `/ready` on each node, then sign in to the admin.

With the bundled Compose file, steps 3 to 5 are:

```bash
git pull
docker compose up --build -d
```

Compose runs the `migrate` service before starting Neti.

Restart Neti after rebuilding it from source on the same machine: the build replaces the admin's compressed stylesheets and scripts, and a running Neti serves 404 for them until it restarts.

## Logging

Neti writes its log to standard output.

| Setting | Default | What it does |
|---|---|---|
| `LOG_FORMAT` | `json` in the container image, `text` otherwise | `json` writes one JSON object per line with the rendered message, for log pipelines. `text` writes readable lines. |

Neti logs at Information level, and the frameworks it uses at Warning. Worth watching for:

- the first-time setup code, while Neti has no owner;
- `Memory mode` at start, if `ConnectionStrings:Postgres` isn't set;
- `Postgres isn't answering yet` while waiting at startup;
- an identity provider whose client secret can't be read;
- startup failures from invalid settings, which name the setting.

The log is for operating Neti. The record of who did what is the audit trail, which can also be written to standard output as JSON lines by the `stdout` exporter; see [audit.md](audit.md).

## Reverse proxy and forwarded headers

Neti listens on plain HTTP on port 8080. Put a reverse proxy in front of it that terminates TLS at the address in `Neti:Auth:Issuer`, and:

- forwards `X-Forwarded-For` and `X-Forwarded-Proto`;
- passes WebSocket upgrades on `/_blazor`, the admin interface's live connection;
- leaves long responses on `/mcp` open and unbuffered, with an idle timeout above 30 seconds ([gateway.md](gateway.md#tool-list-changes));
- sends HSTS, and limits request sizes.

Neti trusts `X-Forwarded-For` and `X-Forwarded-Proto` only from loopback by default. Behind a proxy on another address, list the proxy, or every request appears to come from the proxy: the audit trail records the proxy's address, rate limits put everyone in one bucket, and network allowlists see only the proxy.

| Setting | Default | What it does |
|---|---|---|
| `Neti:ForwardedHeaders:KnownProxies` | loopback only | Proxy IP addresses whose forwarded headers Neti trusts. |
| `Neti:ForwardedHeaders:KnownNetworks` | none | Proxy networks, as CIDR ranges, whose forwarded headers Neti trusts. |

```
Neti__ForwardedHeaders__KnownProxies__0=10.0.0.5
Neti__ForwardedHeaders__KnownNetworks__0=10.0.0.0/24
```

If you route by path at the proxy, for example to keep `/admin` internal, the admin interface also needs `/_blazor`, `/_framework/*` and `/_content/*`. The full list of paths and who calls them is in [security.md](security.md#surfaces).

## Network allowlists

Neti can refuse requests from outside allowed address ranges itself, with one list per surface:

| Setting | Surface |
|---|---|
| `Neti:Network:Clients:AllowedNetworks` | `/mcp`, `/token`, `/revoke`, `/register`, `/.well-known/*` |
| `Neti:Network:Admin:AllowedNetworks` | `/admin/*` |
| `Neti:Network:Browser:AllowedNetworks` | every other path: sign-in and consent, `/account/*`, approval links, identity provider callbacks, and the admin's live connection and scripts |

An empty list, the default, lets everyone in. `/health` and `/ready` are always answered. A refused request gets a 403 and is audited as `network.refused`, at most once a minute per address and surface. Neti checks the address after applying the forwarded headers above. An entry that isn't a valid CIDR range stops Neti at startup.

When to use them, and examples for each security level, are in [security.md](security.md#network-allowlists).

## Rate limits

Neti limits requests per signed-in person, or per client address when the request isn't signed in.

| What | Limit | Setting |
|---|---|---|
| `/mcp` | 600 requests a minute per person, in bursts up to the same number; `0` turns it off | `Neti:Gateway:RequestsPerMinute` |
| OAuth endpoints (`/authorize`, `/token`, `/revoke`), sign-in pages, and the setup wizard | 60 a minute | none |
| `/register`, and entering the setup code | 10 a minute | none |
| Account connection pages, and approval status checks | 30 a minute | none |

A refused request gets 429. On `/mcp` the answer carries `Retry-After`, and the refusal is audited as `mcp.rate_limited` at most once a minute per person.

Many people can share one address: your office or VPN's way out to the internet, or the servers of an AI vendor whose hosted connectors call Neti for all their users. Requests to `/token` and `/register` come from those addresses before anyone is identified. List shared addresses so they aren't throttled as one caller:

| Setting | Default | What it does |
|---|---|---|
| `Neti:RateLimits:SharedNetworks` | none | CIDR ranges many people share. |
| `Neti:RateLimits:SharedMultiplier` | `10` | How many times the per-address limit a shared network gets. |

Vendors that host connectors generally publish the address ranges they call from. An entry that isn't a valid range stops Neti at startup.

## Security level and posture

`Neti:Security:Level` names the level from [security.md](security.md) you're aiming for: `Open`, `Standard`, `Hardened` or `Private`. Any other value stops Neti at startup.

| Setting | Default | What it does |
|---|---|---|
| `Neti:Security:Level` | none (checked as Open) | The level the posture panel checks against. At `Hardened` and `Private`, it also sets shorter token and session lifetimes as defaults. |

At Hardened and Private, the level's defaults are:

| Setting | Default at Hardened and Private |
|---|---|
| `Neti:Auth:AccessTokenLifetime` | 15 minutes |
| `Neti:Auth:RefreshTokenLifetime` | 7 days |
| `Neti:Auth:SessionMaxLifetime` | 14 days |
| `Neti:Auth:Administrators:SessionLifetime` | 2 hours |
| `Neti:Auth:AccountSessionLifetime` | 2 hours |
| `Neti:Auth:ConsentLifetime` | 30 days |

Any of these set anywhere else still wins. See [sign-in.md](sign-in.md#token-and-session-lifetimes) for what each controls.

Owners see a **Security posture** panel on the admin dashboard. It checks each item Neti can see for itself, such as durable storage, an https issuer, a secrets key, sign-in restrictions, allowlists, approvals, prompt security and lifetimes, against the chosen level and the next level up, with a link to fix each. Items outside Neti, such as conditional access at your identity provider, your reverse proxy and your container settings, aren't in the panel; use the checklists in [security.md](security.md) for those.
