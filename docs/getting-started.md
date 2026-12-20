# Getting started

This page takes you from nothing to a working Neti: what you need, running it with Docker Compose, the settings it won't start without, the first-time setup wizard, and connecting a first AI client. It assumes you are the person who will own the installation. For running it day to day, see [operations.md](operations.md); for how sign-in works in depth, see [sign-in.md](sign-in.md); for hardening, see [security.md](security.md).

## What you need

| Requirement | Notes |
|---|---|
| Docker with Compose | The image runs as a non-root `neti` user and listens on port 8080 over plain HTTP. |
| Postgres | Holds everything Neti keeps: servers, access, roles, approvals, prompt security, sign-in providers added in the admin, and the audit trail. Without it Neti runs in [memory mode](#trying-it-out-in-memory-mode). The Compose file includes Postgres 17. |
| Redis 7.2 or later | Optional for one node, required for more than one. The Compose file includes it. See [operations.md](operations.md#redis-and-running-several-nodes). |
| An OpenID Connect identity provider | Microsoft Entra ID, Google Workspace, Okta, Auth0, Keycloak or any other OIDC provider. Everyone who uses Neti signs in through it. |
| A public HTTPS address | Needed for anything beyond trying Neti on your own machine. Neti doesn't terminate TLS itself; put a reverse proxy in front (see [operations.md](operations.md#reverse-proxy-and-forwarded-headers)). |

## How settings are given

Neti reads standard .NET configuration. Setting names in these docs use `:` between sections, such as `Neti:Auth:Issuer`. In environment variables, write each `:` as `__` (two underscores), and list items by index:

```
Neti__Auth__Issuer=https://neti.example.com
Neti__Secrets__Keys__0__Id=k1
Neti__Secrets__Keys__0__Key=<32 random bytes, base64>
ConnectionStrings__Postgres=Host=postgres;Database=neti;Username=neti;Password=...
```

Durations are written as `hh:mm:ss` or `d.hh:mm:ss`, for example `00:15:00` for 15 minutes or `7.00:00:00` for 7 days.

### The `.env` file

At startup Neti also loads a `.env` file from its working directory, or from the nearest parent folder that has one, and uses it for any setting that isn't already in the environment. Real environment variables always win.

Two things follow from this:

- Running Neti from inside a source checkout picks up the checkout's `.env`. To test a clean install, start it from a folder outside the checkout or set every setting explicitly.
- The container image has no `.env` of its own. With Docker Compose, the `.env` next to `docker-compose.yml` is passed to the Neti containers as environment variables, so every line in it reaches Neti. Compose also uses it to fill in the `${...}` values in the Compose file, and sets the Postgres and Redis connection strings itself to point at its own services, whatever `.env` says.

## Required settings

| Setting | Default | What it does |
|---|---|---|
| `Neti:Auth:Issuer` | none; Neti won't start without it | Neti's public base URL. It is the OAuth issuer, the MCP endpoint is `<issuer>/mcp`, and identity provider callbacks are `<issuer>/signin/<provider name>`. |
| `Neti:Secrets:Keys` | none | Keys that encrypt secrets Neti stores: identity provider client secrets entered in the admin, server API keys and client secrets, people's tokens for backend servers, and audit and notification secrets. The setup wizard can't save an identity provider without one. |
| `ConnectionStrings:Postgres` | none (memory mode) | The Postgres database. |

**Issuer rules.** `Neti:Auth:Issuer` must be an absolute URL with no query or fragment, and it must be `https`, except that `http` is allowed for a loopback address such as `http://localhost:8080`. Use the exact address people and AI clients will reach, because clients check it. Entra and Google only accept https redirect URIs for addresses other than localhost, so use your public https address as soon as you go beyond a local trial.

**Secrets keys.** Each key has an `Id` (1 to 16 letters or digits, unique) and a `Key` (32 random bytes, base64). Generate one with:

```bash
openssl rand -base64 32
```

The first key encrypts and every listed key decrypts. Keep keys out of the database and its backups; see [operations.md](operations.md#backups).

## Run with Docker Compose

The repository's `docker-compose.yml` runs Neti with Postgres and Redis. A `migrate` service applies database migrations and must finish before Neti starts. Neti's port is published on `127.0.0.1:8080` only, so it is reachable from the host (and a reverse proxy on it), not from the network.

1. Clone the repository and change into it.

2. Copy `.env.example` to `.env` and fill in:

   ```
   POSTGRES_PASSWORD=<a strong password>
   Neti__Auth__Issuer=http://localhost:8080
   Neti__Secrets__Keys__0__Id=k1
   Neti__Secrets__Keys__0__Key=<output of openssl rand -base64 32>
   ```

   For a real deployment, set `Neti__Auth__Issuer` to your public https address, for example `https://neti.example.com`. Compose refuses to start without a secrets key. `.env.example` lists many more settings with comments, including identity providers, OAuth clients and audit exports; uncomment the ones you need. You'll add client settings in [Connect a first AI client](#connect-a-first-ai-client).

3. Build and start:

   ```bash
   docker compose up --build -d
   ```

4. Check that it is running:

   ```bash
   curl -s http://localhost:8080/ready
   ```

   It answers `Healthy` once Postgres and Redis are reachable.

After changing `.env`, run `docker compose up -d` again to recreate the containers with the new settings.

## Trying it out in memory mode

Without `ConnectionStrings:Postgres`, Neti runs in memory mode: a throwaway SQLite database in the temp folder, created empty at every start and removed on shutdown. It suits a quick look on one machine.

```bash
docker build -t neti:local .
docker run --rm -p 127.0.0.1:8080:8080 \
  -e Neti__Auth__Issuer=http://localhost:8080 \
  -e Neti__Secrets__Keys__0__Id=k1 \
  -e Neti__Secrets__Keys__0__Key="$(openssl rand -base64 32)" \
  neti:local
```

Nothing survives a restart: servers, access, approvals, the audit trail, sign-in providers added in the setup wizard, and the owner are all lost, and Neti asks for first-time setup again. Neti logs a warning at start and the admin says it is in memory mode. To avoid repeating setup while you try things, name the identity provider and owner in configuration instead (`Neti:Auth:Providers` and `Neti:Auth:Administrators:Subjects`; see [sign-in.md](sign-in.md#identity-providers-in-configuration)), since configured owners skip setup.

Don't use memory mode for real work.

## First-time setup

While Neti has no owner, nobody can sign in to AI clients or the account pages; they see "Neti isn't set up yet". The first person to finish setup becomes the owner.

### The setup code

At start, a Neti with no owner prints a one-time setup code in its log:

```
Neti has no owner yet. To set it up, open https://neti.example.com/admin/setup and enter this one-time setup code: ABCD-EFGH-JKMN
It works once, for 24 hours; restart Neti for a new one.
```

Find it with:

```bash
docker compose logs neti | grep -A1 "setup code"
```

- The code works once and expires after 24 hours. Neti keeps only a hash of it.
- After 10 wrong attempts, setup pauses for 15 minutes.
- Restarting Neti replaces the code. With several nodes, one node prints it and the others log which node did.
- To choose the code yourself, for example from a secret store, set `Neti:Setup:Code`. Neti then logs that setup is waiting but not the code.
- If `Neti:Auth:Administrators` names an owner in configuration, there is no setup code and no wizard; that person signs in at `/admin`.

### The wizard

Open `<issuer>/admin/setup` and work through the steps. Progress is kept in a short-lived encrypted cookie, so you can leave and come back; if it expires, enter the code again and any provider you saved is still there.

1. **Setup code.** Enter the code from the log.
2. **Identity provider.** Choose a provider already set up in configuration, or connect a new one: Microsoft Entra ID, Google Workspace, or another OpenID Connect provider. The page shows the redirect URI to register at the provider and step-by-step instructions for Entra and Google. You enter a display name, the tenant (Entra: the directory ID or primary domain; other OIDC: the issuer URL), the client ID and the client secret. Entra's shared `common` and `organizations` tenants are refused, so only your own tenant's accounts can sign in.
3. **Test sign-in.** Sign in with the provider. If it fails, Neti explains the common causes, for example a secret ID entered instead of the secret value, an expired secret, or a redirect URI that doesn't match.
4. **Who can sign in.** Neti shows the claims your test sign-in carried and offers rules that your own account meets: an email domain, a Google Workspace, or membership of groups or roles. Google sign-in must be limited to your Workspace or its email domain. Neti refuses rules that would turn your own account away, and warns if a domain is a public email service or the provider didn't verify the address. For Entra, Neti can show group names instead of IDs if the app registration has the Microsoft Graph application permission `GroupMember.Read.All` with admin consent. See [sign-in.md](sign-in.md#who-may-sign-in).
5. **Owner.** Confirm. The account you tested becomes the owner, with every permission, and the setup code is used up. Providers you started during setup but left without rules are turned off.

The owner lands on a welcome page showing the sign-in rules and the MCP address technicians connect to (`<issuer>/mcp`), followed by two last steps, which also appear on the dashboard until done:

6. **First server.** Add an MCP server. A new server is open to nobody until you choose who can use it; see [servers.md](servers.md) and [access.md](access.md).
7. **Prompt security.** Choose how prompt security starts. Monitor records what it would block or redact without changing anything; see [prompt-security.md](prompt-security.md).

If the owner account is ever lost, name an owner in `Neti:Auth:Administrators` and restart Neti.

## Connect a first AI client

AI clients find Neti's OAuth server from the MCP endpoint and sign the person in through it. Before any client can connect, Neti has to accept the client. By default it accepts only clients listed in configuration, so turn on what your clients use. All of these settings are described in [sign-in.md](sign-in.md#how-clients-get-a-client-id).

| Client | How it connects | What to turn on |
|---|---|---|
| Claude Code, Claude Desktop through `mcp-remote`, and other local clients | from the person's machine; they register themselves with a loopback redirect URI | dynamic registration with loopback redirects |
| Hosted connectors in Claude, ChatGPT, Copilot and similar apps | from the vendor's servers | dynamic registration limited to the vendor's redirect URIs, or client metadata documents from the vendor's hosts |

For example, to accept local clients and Claude's hosted connectors, add to `.env`:

```
Neti__Auth__Registration__Enabled=true
Neti__Auth__Registration__AllowLoopbackRedirects=true
Neti__Auth__Registration__AllowedRedirectUris__0=https://claude.ai/api/mcp/auth_callback
Neti__Auth__Registration__AllowedRedirectUris__1=https://claude.com/api/mcp/auth_callback
```

Then run `docker compose up -d` again. Neti refuses to start with registration turned on and none of these limits set.

Hosted connectors need Neti reachable from the vendor's servers, which means a public https issuer. See [security.md](security.md#the-decision-that-shapes-everything) before choosing.

### Claude Code

```bash
claude mcp add --transport http neti https://neti.example.com/mcp
```

Then run `/mcp` in Claude Code and choose Neti to sign in.

### Claude Desktop through `mcp-remote`

Add Neti to Claude Desktop's configuration file and restart the app:

```json
{
  "mcpServers": {
    "neti": {
      "command": "npx",
      "args": ["mcp-remote", "https://neti.example.com/mcp"]
    }
  }
}
```

### Hosted connectors

In the AI app's connector settings, add a custom connector with the URL `https://neti.example.com/mcp`. Each person adds it and signs in with their own account.

### What the person sees

1. Their AI client opens a browser at Neti's `/authorize` page. With more than one sign-in provider, Neti asks which to use.
2. They sign in at your identity provider. Neti applies the provider's rules; someone who doesn't meet them sees "Sign-in refused", and the refusal is audited.
3. The first time a self-registered or metadata-document client connects, Neti shows a consent page naming the app, where it came from, the account, the access it gets (`mcp`) and where it sends them back to. They choose **Allow** or **Deny**. Neti remembers an Allow for that person and client for 90 days by default.
4. The client receives its tokens and lists tools. People see each server's tools as `<server>__<tool>`, only for servers they are allowed to use.
5. A server that acts as each person with their own account shows a single `<server>__connect` tool until they connect it. Calling it returns a link to `<issuer>/account/connections/<server>/connect`. Their connections are listed at `<issuer>/account/connections`, where they can connect and disconnect servers and sign out. See [servers.md](servers.md).

Claude Desktop through `mcp-remote` doesn't pick up tool list changes while running: after connecting a server, or after an administrator adds one, people restart the app or start a new chat.

## Next steps

- [operations.md](operations.md): storage, upgrades, backups, health checks and running behind a proxy.
- [sign-in.md](sign-in.md): identity providers, client registration and session lifetimes.
- [security.md](security.md): choose a security level and work through its checklist.
- [admin.md](admin.md): the admin interface, roles and permissions.
