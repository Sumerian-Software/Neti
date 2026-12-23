# Hosting Neti securely

Neti's defaults favour getting started: run the container, point it at an identity provider, and connect an AI client. This guide covers what to change as the stakes rise, from an internet-facing gateway with the defaults to one that only answers inside your network. Pick the level that fits the tools you expose and the clients your people use; each level includes everything in the one before it.

## What Neti always does

These hold at every level and can't be switched off:

- **Every call has an identity.** People sign in through your identity provider; Neti has no machine clients or API keys of its own.
- **OAuth 2.1 for clients.** PKCE is required, redirect URIs must match exactly (except the port of an http loopback address), authorization codes are single use, refresh tokens rotate on every use and a replayed one revokes the whole family.
- **Least access by default.** A new MCP server is open to nobody until an administrator chooses who can use it; individual tools can be switched off or retired.
- **Approvals and prompt security.** High-impact calls can be held for a second person, and tool arguments, results and descriptions are scanned for prompt injection.
- **A complete audit trail.** Every sign-in, token decision, tool call and admin change is recorded with who, what, when and the client address. The table is append-only in the database.
- **Encrypted secrets.** Backend tokens, API keys, webhook secrets and notification credentials are encrypted with `Neti:Secrets:Keys` and never shown again.
- **Outbound safety.** Notification channels, webhooks, audit destinations and client metadata documents may only reach public addresses unless you allow otherwise.
- **Safe startup.** Neti refuses to start with an insecure issuer, open client registration, metadata documents with no allowed hosts, the dev sign-in outside Development, or an invalid rate-limit network.
- **A non-root container.** The image runs as the `neti` user from a pinned base image.

## The decision that shapes everything

**Where do your people's AI clients connect from?**

| Client | Who connects to Neti |
|---|---|
| Hosted connectors in the Claude, ChatGPT and Copilot apps (desktop, web and mobile) | the vendor's cloud servers |
| Local clients: Claude Code, Cursor, VS Code, Claude Desktop through `mcp-remote` | the person's own machine |

Hosted connectors need Neti reachable from the vendor's servers, so a gateway that only answers inside your network works with local clients only. A phone on your VPN doesn't change this: the phone talks to the vendor, and the vendor talks to Neti.

## Levels at a glance

| | Open | Standard | Hardened | Private |
|---|---|---|---|---|
| Reachable from | the internet | the internet | vendor ranges and your networks | your networks only |
| Hosted connectors | yes | yes | yes | no |
| Local clients | yes | yes | yes, from your networks | yes, from your networks |
| Admin interface | internet | your networks | your networks | your networks |
| Effort | lowest | configuration | configuration and network rules | network design |

Set `Neti:Security:Level` to `Open`, `Standard`, `Hardened` or `Private` to say which level you're aiming for. At Hardened and Private, it also sets the token and session lifetimes in [Level 3](#level-3-hardened) as defaults; any of those settings made anywhere else still wins. The admin dashboard shows owners a **Security posture** panel that checks every item Neti can see for itself against the chosen level, and the next level up. Items you change in the admin link to the page that changes them; the rest name the setting. Without a level, it checks Open. Items outside Neti, such as conditional access, your reverse proxy and your container, aren't in the panel; use the checklists below for those.

## Level 1: Open

The defaults, reachable from the internet. Identity and Neti's own controls are the protection. Suitable for evaluation, or for tool sets where a mistake is cheap.

Even here, do these:

- [ ] Set `ConnectionStrings:Postgres`. Without it Neti runs in memory mode, which loses the audit trail, approvals and every setting when it restarts; use it only to try Neti out.
- [ ] Serve Neti over HTTPS. `Neti:Auth:Issuer` must be an https URL (or loopback for local testing).
- [ ] Set `Neti:Secrets:Keys` to a key generated with `openssl rand -base64 32`, and keep it out of the database and its backups.
- [ ] Leave `Neti:Auth:DevSignIn` off. It is refused outside Development, but don't configure it in production at all.
- [ ] Behind a reverse proxy, set `Neti:ForwardedHeaders:KnownProxies` or `KnownNetworks` so the audit trail and rate limits see real client addresses rather than the proxy's.
- [ ] Restrict sign-in at the identity provider: required claims such as a tenant (`tid`) and a group, or allowed email domains.

What remains open: every unauthenticated endpoint is reachable by anyone, and a stolen session or token works from anywhere until it expires.

## Level 2: Standard

The recommended baseline. Everything still works, including hosted connectors on phones.

**In front of Neti**
- [ ] A reverse proxy or web application firewall terminates TLS, sends HSTS, and limits request sizes.
- [ ] `/admin` answers only from your office or VPN addresses: a path rule at the proxy, or `Neti:Network:Admin:AllowedNetworks` in Neti. This is the largest single improvement at this level.

**Identity provider**
- [ ] Conditional access on Neti's app registration: require MFA, and a compliant device or a trusted location. Every way into Neti passes through this sign-in.

**Data**
- [ ] Postgres and Redis on a private network only, with TLS and passwords.
- [ ] Neti connects to Postgres as a role that doesn't own the `audit` schema, so the append-only trigger is out of its reach.
- [ ] `Neti:Secrets:Keys` lives in a secrets manager. Rotate by adding a new key first; the first key encrypts and all of them decrypt.
- [ ] Backups are encrypted and exclude the secrets keys.

**Neti**
- [ ] Approvals in **Enforce**, with "Second person" for high-risk calls.
- [ ] Prompt security in **Enforce**, or Monitor while you tune it.
- [ ] Each MCP server open only to the groups that need it.
- [ ] Audit events stream to your SIEM through an audit destination or `Neti:Audit:Exports`, so the record also lives outside Neti.
- [ ] Shared addresses (your office or VPN's way out, and the ranges your AI vendors publish) listed under `Neti:RateLimits:SharedNetworks`, so busy networks aren't throttled as one caller.

## Level 3: Hardened

Narrows who can reach Neti and how long access lasts, while keeping hosted connectors.

**Network**
- [ ] Split by surface, at the proxy or with Neti's own allowlists (see [Network allowlists](#network-allowlists) and [Surfaces](#surfaces)):
  - the machine endpoints (`/mcp`, `/token`, `/revoke`, `/register`, `/.well-known/*`) answer only the address ranges your AI vendors publish, plus your networks for local clients;
  - the browser pages (`/authorize/*`, `/account/*`, `/admin/*`, and the admin's `/_blazor`, `/_framework/*` and `/_content/*`) answer only your networks.
- [ ] Neti's outbound traffic is limited to what it needs: your identity provider, your MCP servers and their authorization servers, notification and audit endpoints, Postgres and Redis.

**Sessions and tokens** (all under `Neti:Auth`)
- [ ] `AccessTokenLifetime`: 15 minutes (default 1 hour).
- [ ] `RefreshTokenLifetime`: 7 days (default 30 days).
- [ ] `SessionMaxLifetime`: 7 to 14 days (default 90 days); people sign in again after this.
- [ ] `Administrators:SessionLifetime`: 1 to 2 hours (default 8 hours).
- [ ] `AccountSessionLifetime`: 1 to 2 hours (default 8 hours).
- [ ] `ConsentLifetime`: 30 days (default 90 days).

**Clients**
- [ ] Prefer pinned clients under `Neti:Auth:Clients`, or client metadata documents limited to your vendors' hosts (`ClientMetadataDocuments:AllowedHosts`).
- [ ] If dynamic registration is on, allow only your vendors' redirect URIs (`Registration:AllowedRedirectUris`), or require `Registration:InitialAccessToken`, and leave `Registration:AllowLoopbackRedirects` off unless people use local clients.

**Container**
- [ ] Read-only root filesystem, all Linux capabilities dropped, no privilege escalation.
- [ ] Rebuild regularly to pick up base image fixes; keep the image pinned by digest.

**Policy**
- [ ] Sensitive servers in allowlist mode, so new tools wait for review.
- [ ] Tool rules of "Always need a second person" for destructive tools, since owners and people with **Approvals: Confirm own high-risk calls** confirm other high-risk calls themselves; avoid standing approvals on sensitive servers.

**Monitoring**
- [ ] Alerts in your SIEM on denied actions, `mcp.rate_limited`, approval decisions, prompt security blocks, and sign-ins from unexpected addresses.

What you take on: keeping the vendors' address ranges current (connectors stop working if a vendor changes them before you update), and approvers need your network to open approval links.

## Level 4: Private

Neti has no public address; only your networks reach it.

- [ ] Neti listens on an internal address reached over your VPN or private network.
- [ ] Only local clients work. Hosted connectors in the vendors' apps can't reach Neti.
- [ ] Everything in Hardened that still applies; the vendor address ranges are no longer needed.
- [ ] Optionally, mutual TLS between your network and Neti, and dedicated workstations for administrators.

Suitable for regulated environments, or for tool sets with severe impact, such as identity administration across many tenants.

## Network allowlists

Neti can refuse requests from outside allowed address ranges itself, so the Hardened and Private levels don't depend on a proxy that routes by path. Each surface has its own list; an empty list lets everyone in, which is the default.

| Setting | Surface |
|---|---|
| `Neti:Network:Clients:AllowedNetworks` | what AI clients call: `/mcp`, `/token`, `/revoke`, `/register`, `/.well-known/*` |
| `Neti:Network:Browser:AllowedNetworks` | what browsers open: sign-in and consent, `/account/*`, approval links, identity provider callbacks, and the admin's live connection and scripts (`/_blazor`, `/_framework/*`, `/_content/*`) |
| `Neti:Network:Admin:AllowedNetworks` | `/admin/*` pages |

The admin's pages are under `/admin`, but once loaded they talk to Neti over `/_blazor` and load scripts from `/_framework` and `/_content`, which fall under the Browser list. Keeping the admin to your networks with the Admin list alone therefore still leaves those paths open to whoever the Browser list allows; they're useless without an admin sign-in, but list your networks under Browser too if that matters.

`/health` and `/ready` are always answered. A refused request gets a 403 and is audited as `network.refused`, at most once a minute per address and surface. Neti checks the address after applying `Neti:ForwardedHeaders`, so behind a proxy, list the proxy there or every request appears to come from it. An entry that isn't a valid CIDR range stops Neti at startup.

For example, to keep hosted connectors working while limiting everything else to your networks:

```
Neti__Network__Clients__AllowedNetworks__0=<your AI vendor's published range>
Neti__Network__Clients__AllowedNetworks__1=<your VPN range>
Neti__Network__Browser__AllowedNetworks__0=<your VPN range>
Neti__Network__Admin__AllowedNetworks__0=<your VPN range>
```

## Offboarding and lost devices

On the Access page, open a person under People. Their page shows what they hold now: their AI client sign-ins grouped by client, their connected accounts and their approvals. Each sign-in shows the app and system it came from and the address it last refreshed from, and sign-ins from the same device are grouped; Neti keeps these only as long as the sign-in lasts. A hosted connector refreshes from its vendor's servers, so its sign-ins show as coming through those servers rather than from the person's device. It offers these actions:

- **End this sign-in**, next to each sign-in, signs out just that one. **End all** does the same for every sign-in in one client. Use them when one device is lost and you can tell which sign-in is its.
- **Sign out everywhere** revokes every AI client token they hold, and their admin and account pages stop working within a minute. Use it for a lost or stolen device when you can't tell which sign-in is its; they can sign in again.
- **Revoke all access** does the same, disconnects every account they connected at backend servers (revoking each at its server where supported), ends their open approval requests and unused approvals, and revokes standing approvals granted to them alone. Each part runs even if another fails; the page lists the result of each, names any server where the account couldn't be revoked so you can revoke it there, and offers to try the failed parts again. Use it when someone leaves, and disable them at your identity provider too, or they can sign in again.

Each needs the Access: Manage access permission and is audited. If you act on yourself, you're signed out of the admin straight away.

## Surfaces

Use this to write proxy rules for the Hardened level. A proxy that passes only `/admin*` to administrators breaks the admin: its pages load, but nothing on them responds, because the live connection under `/_blazor` is refused.

| Paths | Called by | Purpose |
|---|---|---|
| `/mcp` | AI clients: the vendor's servers for hosted connectors, the person's machine for local clients | tool calls |
| `/token`, `/revoke`, `/register` | AI clients, the same as `/mcp` | OAuth token exchange, revocation and registration |
| `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource` | AI clients | OAuth discovery |
| `/authorize`, `/authorize/*` | the person's browser | sign-in and consent for an AI client |
| `/account/*` | the person's browser | sign-in, connecting accounts at backend servers, approval status pages |
| `/admin/*` | administrators' browsers | the admin interface's pages |
| `/_blazor`, `/_framework/*`, `/_content/*` | administrators' browsers | the admin interface's live connection and scripts |
| `/signin/*` | the person's browser | identity provider callbacks |
| `/health`, `/ready` | your load balancer or orchestrator | health checks |

## Settings reference

Durations are written as `hh:mm:ss` or `d.hh:mm:ss`, for example `00:15:00` for 15 minutes or `7.00:00:00` for 7 days. In environment variables, replace each `:` in a setting's name with `__`, for example `Neti__Auth__AccessTokenLifetime`.

| Setting | Default | Hardened suggestion |
|---|---|---|
| `Neti:Security:Level` | none (checked as Open) | Hardened |
| `Neti:Auth:Issuer` | required | your public https URL |
| `Neti:Auth:AccessTokenLifetime` | 1 hour | 15 minutes |
| `Neti:Auth:RefreshTokenLifetime` | 30 days | 7 days |
| `Neti:Auth:SessionMaxLifetime` | 90 days | 7 to 14 days |
| `Neti:Auth:ConsentLifetime` | 90 days | 30 days |
| `Neti:Auth:AccountSessionLifetime` | 8 hours | 1 to 2 hours |
| `Neti:Auth:Administrators:SessionLifetime` | 8 hours | 1 to 2 hours |
| `Neti:Admin:FreshSignInWindow` | 10 minutes | 10 minutes or less |
| `Neti:Auth:Registration:Enabled` | off | on only if your clients need it |
| `Neti:Auth:Registration:AllowedRedirectUris` | none | your vendors' callbacks only |
| `Neti:Auth:Registration:AllowLoopbackRedirects` | off | on only for local clients |
| `Neti:Auth:Registration:InitialAccessToken` | none | set, if clients can present it |
| `Neti:Auth:ClientMetadataDocuments:AllowedHosts` | none | your vendors' hosts only |
| `Neti:ForwardedHeaders:KnownProxies`, `KnownNetworks` | none | your proxies |
| `Neti:RateLimits:SharedNetworks` | none | your egress addresses and your vendors' ranges |
| `Neti:RateLimits:SharedMultiplier` | 10 | 10 |
| `Neti:Network:Clients:AllowedNetworks` | everyone | your vendors' ranges and your networks |
| `Neti:Network:Browser:AllowedNetworks` | everyone | your networks |
| `Neti:Network:Admin:AllowedNetworks` | everyone | your networks |
| `Neti:Gateway:RequestsPerMinute` | 600 per person | lower if your people make few calls |
| `Neti:Secrets:Keys` | required for secrets | from a secrets manager, rotated yearly |
| `Neti:Audit:RetentionDays` | 0 (keep forever) | your retention policy, at least 30 |
| `Neti:Audit:AllowPrivateDestinations` | off | on only for an internal collector |
| `Neti:Approvals:AllowPrivateNotificationTargets` | off | off |
| `Neti:Approvals:AllowPrivateSmtpHost` | off | on only for an internal mail relay |
| `Neti:Connections:AllowPrivateAuthorizationServers` | off | off |
