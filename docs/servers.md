# MCP servers

Neti sits in front of the MCP servers your technicians use, such as a PSA, an RMM or a Microsoft 365 management server like CIPP, and offers their tools through one endpoint. This page covers registering a server, the four ways Neti can authenticate to it, how per-user OAuth connections work, server health, and what clients see when a server or its tools change. Who may use a server, and which of its tools are offered, is covered in [access.md](access.md).

## Registering a server

Servers are managed under **MCP servers** in the admin interface. Seeing the list needs `servers.read`; adding, editing, enabling, disabling and deleting need `servers.manage` (see [admin.md](admin.md#permissions)).

To add a server:

1. On **MCP servers**, choose **Add server**. Adding a server needs a recent sign-in ([fresh sign-in](admin.md#fresh-sign-in-for-high-impact-changes)).
2. Enter the **Name**, an optional **Display name** and the **URL**.
3. Choose the **Authentication** mode and fill in its fields (see below).
4. Choose **Add server**.

A new server is open to nobody. If you hold `access.manage`, Neti takes you straight to the server's **Access and tools** page to choose who can use it; otherwise someone who holds it has to. See [access.md](access.md).

| Field | Rules |
|---|---|
| Name | 1 to 32 lowercase letters, digits and dashes, with no leading or trailing dash and no `__`. `neti` is reserved for Neti's own tools and `new` can't be used. It can't be changed later. |
| Display name | Optional, up to 100 characters. Shown on the connections page and in connect messages. |
| URL | The server's Streamable HTTP endpoint, for example `http://tools.internal:3001/mcp`. An absolute `http` or `https` URL, without credentials or a fragment. |

### Tool names

Neti offers each server's tools as `<server>__<tool>`, for example `psa__create_ticket` for the `create_ticket` tool of a server named `psa`. The prefix keeps tools of different servers apart and tells Neti where to route each call, which is why a server's name can't change once clients know its tools.

## Authentication modes

| Mode | Who the server sees | Sessions |
|---|---|---|
| **None (shared)** | Neti, with no credentials | One session shared by every user |
| **API key (shared)** | The key's owner, for every user | One session shared by every user |
| **Client id and secret (shared)** | One application, for every user | One session shared by every user |
| **OAuth, per user** | Each person, with their own account at the server | One session per person |

### None (shared)

For servers that need no credentials, typically on a private network. Anyone who can use the server through Neti gets the same access.

### API key (shared)

Neti sends one key in a header on every call. Everyone who can use the server acts as the key's owner, so choose a key with no more rights than the people using it need, and limit the server to those people.

- **Header**: the header the key is sent in, `Authorization` by default, or for example `X-API-Key`. Headers the transport sets itself (such as `Host`, `Content-Type`, `Cookie`, `Mcp-Session-Id`) can't be used.
- **Header value**: the full value, for example `Bearer sk_123` for `Authorization`, or just the key for `X-API-Key`. Up to 4096 printable characters on one line.

The key is encrypted with `Neti:Secrets:Keys`, which must be set to store one, and is never shown again; leave the field blank when editing to keep it. Neti sends it only to the server's own origin and never follows redirects. If you change the URL to another origin (scheme, host or port), Neti asks for the key again, so a stored key never follows a server to a new address.

### Client id and secret (shared)

For servers that accept an application's own access token (the OAuth client credentials grant). Neti exchanges a client id and secret for a token at the token URL and sends the token with every call. No one signs in at the server, and everyone who can use the server acts as that application, so give it no more rights than those people need and limit the server to them. People still sign in to Neti, and the audit trail records who made each call.

- **Token URL**: the authorization server's token endpoint, https (or http on loopback), for example `https://login.microsoftonline.com/<tenant id>/oauth2/v2.0/token`. You choose this address, so Neti reaches it at a private address too, and `Neti:Connections:AllowedAuthorizationServers` doesn't apply to it.
- **Client id** and **Client secret**: the application's credentials. Neti sends them in the `Authorization` header (`client_secret_basic`), or in the form (`client_secret_post`) when the authorization server refuses that.
- **Scopes**: optional, space separated. Microsoft Entra needs `<application id URI>/.default`.
- **Audience**: optional, for authorization servers that need to be told which API the token is for. Sent as both `audience` and `resource`. Leave it blank for Microsoft Entra.

The secret is encrypted with `Neti:Secrets:Keys`, which must be set to store one, and is never shown again; leave the field blank when editing to keep it. Neti asks for it again if you change the token URL, the client id or the server's origin (scheme, host or port).

Each node keeps its token in memory only. It requests a new one shortly before the token expires (`Neti:Connections:RefreshAhead`) or when the server answers 401. If the token endpoint refuses or can't be reached, the server's tools are unavailable, calls are answered as not run, and the reason is audited as `connections.server_token.failed`, at most once a minute for each server, reason and node.

### OAuth, per user

Every call runs as the person making it, with their own account at the server, so the server's own permissions and audit apply to each technician. Neti never forwards its own tokens. Instead it is an OAuth client of the server's authorization server and holds a separate grant for every person and server. Most servers need nothing more than the URL; the fields under **Set sign-in details by hand** are for servers that need them:

- **Scopes**: space separated. By default Neti asks for what the server's challenge or metadata asks for.
- **Authorization server**: the issuer URL the server must use for sign-in (https, or http on loopback). With it set, Neti refuses any other. It is required with a client id.
- **Client id** and **Client secret**: only for an authorization server that supports neither client metadata documents nor dynamic registration. Register the **Redirect URI** the form shows, `<issuer>/account/connections/<server>/callback`, with that client. The secret is optional (leave it blank for a public client), encrypted with `Neti:Secrets:Keys`, and dropped when the client id or authorization server changes.

## How per-user OAuth works

### Discovery

When a person first connects, Neti:

1. Calls the server without a token and reads its 401 challenge, which points at the server's protected resource metadata (RFC 9728).
2. Reads that metadata to find the authorization server, then the authorization server's own metadata (RFC 8414 or OpenID discovery).
3. Chooses how to identify itself (below) and sends the person to sign in, using authorization code with PKCE S256, the `resource` indicator (RFC 8707) and the `iss` check (RFC 9207).

The backend names its authorization server, so Neti treats that address with care: it reaches authorization servers only at public addresses unless `Neti:Connections:AllowPrivateAuthorizationServers` is set, never follows redirects, and limits the size of every response. Set the private setting when your authorization server is an internal identity provider, or for local testing.

`Neti:Connections:AllowedAuthorizationServers` lists the only issuers any backend may send people to, for example your Entra tenant (`https://login.microsoftonline.com/<tenant id>/v2.0`). Neti then reads each one's metadata from the trusted issuer itself, so a backend can't bounce a sign-in to another authorization server. Unset, every authorization server is accepted, and a hostile server could send people to another authorization server they use unless that one returns `iss`. Set it once you know which issuers your servers use.

### How Neti identifies itself

In order of preference:

1. **A configured client**: the client id (and secret) set on the server.
2. **A client metadata document**: Neti publishes one per server at `<issuer>/account/connections/<server>/client.json` and uses its URL as the client id. Only for a Neti on a public https address, and only with authorization servers that support these documents and return `iss`.
3. **Dynamic registration** (RFC 7591): Neti registers itself at the authorization server's registration endpoint, once per server and issuer, and keeps the registration.

If none applies, connecting fails with a message saying an administrator has to set a client id. Client registrations are audited as `connections.client.registered`.

### Connecting and disconnecting

Until a person connects, a per-user server's tools appear in their AI client as a single tool, `<server>__connect`. Calling it, or any tool of that server, gives them a link to `<issuer>/account/connections/<server>/connect`:

- Clients that support URL elicitation receive the link as an elicitation the client can open. When several calls to the same server arrive together, only the first one asks. The others are answered with the link and told to retry once the person has connected. Neti asks again after a minute, or sooner if the person connects or disconnects in between.
- Other clients get the link in the tool's answer, with an instruction to open it in a browser and try again.

The link signs the person in to Neti in their browser (`/account/signin`, with the same providers and allow rules) and connects whoever is signed in there, so a forwarded link can't attach someone else's account. They have `Neti:Connections:FlowLifetime` (10 minutes) to finish signing in at the server. Once connected, their client is told its tool list changed (see [Tool list changes](#tool-list-changes)) and the server's real tools replace the connect tool.

People manage their own connections at `/account/connections`. It lists every enabled per-user server with its status (Not connected, Connected since a date, or Needs reconnecting) and **Connect** and **Disconnect** buttons. Disconnecting deletes the grant and revokes it at the server where the server supports revocation. Administrators can disconnect everything a person connected with **Revoke all access** on the person's page (see [access.md](access.md#people)).

### Tokens and refresh

Access and refresh tokens are encrypted with `Neti:Secrets:Keys`, bound to their person and server, and stored in the `connections` schema. Neti refreshes an access token shortly before it expires (`Neti:Connections:RefreshAhead`, 1 minute) or when the server answers 401, and makes sure two nodes never spend the same refresh token. If the authorization server refuses the refresh, or there is no refresh token, the connection is marked **Needs reconnecting**: the person sees the connect tool again, and a call tells the AI their connection "has expired or was revoked" with the link to reconnect.

A grant also stops counting, and the person has to connect again, when:

- the server's URL changes (grants are tied to the URL they were made for);
- the server's client id or authorization server changes;
- the server stops using per-user OAuth, or is deleted (its grants and registrations are removed on every node).

### What the AI is told

| Situation | Answer to the AI |
|---|---|
| Not connected | The server's tools act as the person and their account isn't connected yet, with the connect link |
| Connection expired or revoked | The connection has expired or was revoked, with the link to reconnect |
| Authorization server unreachable | The server's sign-in service is unavailable, the tool was not run, retry |

Connects, refusals, failed connects (`connections.connect.failed`), failed refreshes (`connections.refresh.failed`) and disconnects (`connections.disconnected`) are all audited.

### Per-user sessions

Each person gets their own session with each per-user server, opened on first use and closed after `Neti:Gateway:UserSessionIdleTimeout` (10 minutes) unused. A session sends the person's token only to the server's own origin and never follows redirects. Connecting or disconnecting closes the person's session on every node, so the next call uses their current token.

## Server health

The **MCP servers** page shows each enabled server's health from the last hour of the audit trail, so every node agrees and a restart forgets nothing:

- **Healthy**: calls in the last hour, the latest of which got an answer.
- **Failing**: the latest call in the last hour failed because the server didn't answer: it was unreachable (`server_unavailable`), didn't answer in time (`server_timeout`) or dropped the connection (`server_disconnected`). A tool returning an error doesn't count.
- **No calls in the last hour**.

The dashboard counts failing servers, and `neti__list_servers` reports the same health. When a server was restarted or swapped and calls to it keep failing, choose **Reconnect** from its menu (needs `servers.reconnect`). After a confirmation, every node closes its connections to it, including each person's own session; calls already running may fail, and people reconnect automatically on their next call. It is audited as `gateway.server.reconnect`.

The page also shows how many of each server's tools are offered, and flags tools whose descriptions prompt security has matched, with a link to the detections.

## Enabling, disabling and deleting

- **Disable** a server with its switch on the MCP servers page. Its tools disappear for everyone within seconds, and calls to them are answered as unknown tools. Its settings, access rules and people's connections are kept. The confirmation offers **Undo**.
- **Enable** it again with the same switch; its tools reach clients within seconds.
- **Edit** changes the display name, URL and authentication. The name can't change. Saving fails if someone else changed the server since you opened it; reload and try again.
- **Delete** removes the server for good. Its tools disappear for every technician, on every node, within seconds, and people's grants for it are removed. Deleting needs a recent sign-in.

Every change is audited as `registry.server.created`, `registry.server.updated` or `registry.server.deleted`, and reaches every node within seconds.

## Tool list changes

Neti lists each server's tools when a client asks and reuses the list for `Neti:Gateway:ToolListCacheDuration` (30 seconds). When a server announces that its tools changed (`notifications/tools/list_changed`), Neti drops its cached list, so the next listing is current. A server's new tools appear as offered or waiting for review according to its tool policy ([access.md](access.md#tool-policy)).

Neti itself sends `notifications/tools/list_changed` to connected clients when:

- an administrator adds, changes, enables, disables or deletes a server;
- access groups, server access, tool choices or tool overrides change;
- a person connects or disconnects a per-user server (only that person's clients are told).

Clients that open a session with `initialize` (protocol 2025-11-25 and earlier) receive these through it. Clients on the stateless 2026-07-28 revision, such as Claude Code, receive them on a `subscriptions/listen` stream. The `/mcp/lean` endpoint sends none, because its own tools never change.

### Clients that need a restart

Some clients don't act on `list_changed`. Claude Desktop connecting through `mcp-remote` doesn't yet, so its users restart the app or start a new chat after connecting a server or after an administrator adds one or changes their access. Tell technicians this when you roll out a new server.

## Settings

| Setting | Default | What it does |
|---|---|---|
| `Neti:Connections:AllowPrivateAuthorizationServers` | `false` | Lets Neti reach authorization servers at loopback and private addresses |
| `Neti:Connections:AllowedAuthorizationServers` | none (any) | The only issuers a backend may send people to |
| `Neti:Connections:FlowLifetime` | `00:10:00` | How long a person has to finish signing in at the server |
| `Neti:Connections:HttpTimeout` | `00:00:15` | Timeout of each call to an authorization server |
| `Neti:Connections:DiscoveryCacheDuration` | `01:00:00` | How long a server's discovered authorization server is reused |
| `Neti:Connections:RefreshAhead` | `00:01:00` | How close to expiry an access token is replaced before use |
| `Neti:Gateway:UserSessionIdleTimeout` | `00:10:00` | When an unused per-user session is closed |
| `Neti:Gateway:ToolListCacheDuration` | `00:00:30` | How long a server's tool list is reused |
| `Neti:Gateway:BackendRefreshInterval` | `00:01:00` | How often each node reloads the server list even without a change notice |
| `Neti:Secrets:Keys` | none | Encrypts API keys, client secrets and people's tokens; required to store any of them |
