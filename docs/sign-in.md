# Sign-in

This page covers how people sign in to Neti and how AI clients get access on their behalf: the identity providers people sign in with and the rules for who may, the OAuth 2.1 authorization server Neti runs for AI clients, how clients get a client ID, consent, token and session lifetimes, revocation, the account pages, signing people out everywhere, and the fresh sign-in Neti asks for before sensitive actions. For hardening choices, see [security.md](security.md); for installing Neti, [getting-started.md](getting-started.md).

## How it fits together

Neti never handles passwords. Every way into Neti passes through a sign-in at your identity provider:

| Who | Where they sign in | What they get |
|---|---|---|
| A person using an AI client | `/authorize`, opened by the client | OAuth tokens for the client, bound to Neti's MCP endpoint |
| An administrator | `/admin/signin` | an admin cookie |
| A person connecting accounts or confirming an approval | `/account/signin` | an account cookie |

All three use the same identity providers and the same rules for who may sign in. Every sign-in, refusal and token decision is audited.

Neti is its own OAuth authorization server for its MCP endpoint. It issues its own opaque tokens and never passes an identity provider's tokens on to AI clients or MCP servers.

## Identity providers

People sign in through OpenID Connect providers. There are two ways to set one up:

- **In the admin interface**, during [first-time setup](getting-started.md#first-time-setup) or later on the admin **Sign-in** page (`/admin/identity`). Changes apply without a restart. The client secret is encrypted with `Neti:Secrets:Keys`, which must be configured first.
- **In configuration**, under `Neti:Auth:Providers`. These are shown in the admin but changed only in configuration. A provider set up in configuration takes precedence over one with the same name added in the admin.

With more than one provider, Neti shows a chooser.

### Presets in the admin interface

| Preset | You enter | Neti uses |
|---|---|---|
| Microsoft Entra ID | the directory (tenant) ID, or the tenant's primary domain such as `contoso.onmicrosoft.com` | issuer `https://login.microsoftonline.com/<tenant>/v2.0`; the `oid` claim as the person's ID; `preferred_username` as name and email |
| Google Workspace | nothing beyond the client ID and secret | issuer `https://accounts.google.com`; the `sub` claim as ID; `email` as name and email |
| Other OpenID Connect provider (Okta, Auth0, Keycloak, JumpCloud and others) | the issuer URL | the `sub` claim as ID; `email` as email |

Entra's shared `common`, `organizations` and `consumers` tenants are refused in the admin, so only your own tenant's accounts can sign in. Google sign-in set up in the admin must be limited to your Workspace or its email domain.

The admin can run a test sign-in against a provider before people use it. Changing sign-in providers needs a [fresh sign-in](#fresh-sign-in-for-sensitive-actions).

### Registering Neti at the provider

Register Neti as a web application (a confidential client using the authorization code flow) with the redirect URI:

```
<issuer>/signin/<provider name>
```

for example `https://neti.example.com/signin/entra`. The admin shows the exact address to copy. Neti requests the scopes `openid profile email` unless you configure others, and uses PKCE.

For Entra, the setup page also suggests:

- under **Token configuration**, add a groups claim with **Groups assigned to the application**, so sign-ins carry the groups you can write rules on;
- in **Enterprise applications**, set **Assignment required** and assign the group of people who should use Neti, so Entra turns everyone else away before Neti sees them;
- note when the client secret expires: sign-in stops working that day until a new one is entered.

Entra sends group object IDs. To show group names in setup and the admin, and to pick groups by name, give the app registration the Microsoft Graph application permission `GroupMember.Read.All` with admin consent. Neti calls Graph as the app with the provider's client secret; sign-in itself doesn't change. To [import people before they sign in](access.md#importing-people-before-they-sign-in), add `User.Read.All` too.

### Microsoft Graph permissions

The key icon on an Entra provider's row on the **Sign-in** page opens its **Microsoft connection**: whether Entra accepts the client secret, and which Graph permissions the app registration holds. It needs a client secret. Both permissions are optional, and sign-in works without them.

| Application permission | What Neti uses it for |
|---|---|
| `GroupMember.Read.All` | Showing and picking groups by name |
| `User.Read.All` | Importing people, together with `GroupMember.Read.All` |

If one is missing, add it to the app registration first, then approve it in one of these ways:

| Way | Role needed in Entra | What it approves |
|---|---|---|
| **Grant admin consent** on the page | Privileged Role Administrator or Global Administrator | Every Microsoft Graph permission listed on the app registration |
| The Azure CLI commands on the page | Global Administrator | Every permission listed on the app registration, for all APIs, without a page to review them |

An Application Administrator or Cloud Application Administrator can't approve these permissions. Consent may also remove permissions granted earlier that are no longer listed on the app registration.

If someone else has to approve, **Copy a request for an administrator** gives you a message with the permissions, the role needed and the link. They don't need access to Neti: Microsoft sends them to a page that says whether it worked.

Neti never grants itself permissions: that would need rights close to full control of the tenant. Entra can take a few minutes to apply a change; after you approve one, the page keeps checking for five minutes. **Check again** asks with a new token.

The dashboard and the **Sign-in** page warn people with `signin.manage` when a missing permission affects something in use: `GroupMember.Read.All` when a rule names an Entra group, and both when people are imported. They also warn when Entra refuses the provider's settings, such as an expired client secret, which stops everyone signing in with it; the page says how to fix it. Neti checks when one of those pages is opened, at most every few minutes, and sends no message elsewhere, so note when the secret expires.

### Who may sign in

Each provider can restrict who signs in. Anyone who doesn't meet the rules is refused, and the refusal is audited with the reason.

- **Allowed email domains.** The email claim must end in one of the listed domains. When the email claim is the standard `email`, the provider must also send `email_verified` as true, since self-service providers let people claim any address. Other email claims, such as Entra's `preferred_username`, are issued by the directory and accepted as they are.
- **Required claims.** Each rule names a claim and one or more values; the person must have that claim with one of the values. Every rule must match. Use it for a group or role (`groups`, `roles`), a Google Workspace (`hd`), or an Entra tenant (`tid`).

Set restrictions even when the provider also restricts sign-in; the security posture panel flags providers without them. Provider-side controls such as Entra's conditional access and assignment still apply on top, since every way into Neti passes through the provider's sign-in.

Who may use each MCP server is a separate decision, made on access groups in the admin; see [access.md](access.md). Neti records each person and the claims named in the provider's `GroupClaims` at every sign-in, so a group change at the provider applies from the person's next sign-in.

### Identity providers in configuration

Configure providers under `Neti:Auth:Providers`, one per index. [configuration.md](configuration.md#sign-in) has worked examples for Entra, Google, a plain OAuth2 provider and a local mock. Give each `ClientSecret` as a secret file rather than an environment variable.

| Setting | Default | What it does |
|---|---|---|
| `Name` | required | Lowercase ID, 1 to 32 letters, digits or dashes. Prefixes people's IDs and names the callback path. `dev` and `client` are reserved. |
| `DisplayName` | the name | Shown on the sign-in button. |
| `Type` | required | `oidc` for any OpenID Connect provider, or `oauth2` for a plain OAuth2 provider with no ID token, whose user info JSON supplies the identity. |
| `ClientId`, `ClientSecret` | required, none | The credentials Neti was given at the provider. |
| `Authority` | required for `oidc` | The provider's issuer URL. https, or http only for localhost. |
| `AuthorizationEndpoint`, `TokenEndpoint`, `UserInfoEndpoint` | required for `oauth2` | The provider's endpoints. |
| `UsePkce` | `true` | Use PKCE with the provider. |
| `Scopes` | `openid profile email` for `oidc`, none for `oauth2` | Scopes requested from the provider. |
| `SubjectClaim` | `sub` for `oidc`, `id` for `oauth2` | The claim holding the person's stable ID. |
| `NameClaim` | first of `preferred_username`, `email`, `name` | The claim shown as the person's name in the audit trail and on consent. |
| `EmailClaim` | `email` | The claim checked by `AllowedEmailDomains`. |
| `AllowedEmailDomains` | none | See [Who may sign in](#who-may-sign-in). |
| `RequiredClaims` | none | Each entry has a `Claim` and `Values`. |
| `GroupClaims` | `groups` and `roles` | Claims recorded at each sign-in for access group and role rules. |

For example, Entra in one tenant, limited to one group:

```
Neti__Auth__Providers__0__Name=entra
Neti__Auth__Providers__0__DisplayName=Microsoft
Neti__Auth__Providers__0__Type=oidc
Neti__Auth__Providers__0__Authority=https://login.microsoftonline.com/<tenant id>/v2.0
Neti__Auth__Providers__0__SubjectClaim=oid
Neti__Auth__Providers__0__ClientId=<application id>
Neti__Auth__Providers__0__ClientSecret=<secret value>
Neti__Auth__Providers__0__RequiredClaims__0__Claim=groups
Neti__Auth__Providers__0__RequiredClaims__0__Values__0=<group object id>
```

For Entra, use `oid` as the subject claim: Entra's `sub` differs per app registration.

**People's IDs.** Neti identifies each person as `<provider name>:<id>`, for example `entra:3f2a…`. Owners, roles, access groups, approvals and the audit trail all refer to these IDs, so don't rename a provider once people use it: they would become new people to Neti.

**Several Entra tenants.** To accept work accounts from more than one tenant, use the authority `https://login.microsoftonline.com/organizations/v2.0` with a `RequiredClaims` rule on `tid` listing the allowed tenant IDs. That authority publishes a `{tenantid}` issuer template, which Neti resolves with each token's `tid`. Without a `tid` rule, every sign-in through it is refused.

**Removing a provider.** Removing or turning off a provider signs out everyone who signed in with it: their AI clients' tokens stop working and their refresh tokens are refused.

### Development sign-in

For local development only, `Neti:Auth:DevSignIn` adds a sign-in where anyone who knows a passphrase signs in as any email address, with the ID `dev:<email>`.

| Setting | Default | What it does |
|---|---|---|
| `Neti:Auth:DevSignIn:Enabled` | `false` | Turns the dev sign-in on. |
| `Neti:Auth:DevSignIn:Password` | none | The passphrase, at least 12 characters. |

Neti refuses to start with it enabled unless `ASPNETCORE_ENVIRONMENT` is `Development`. Don't configure it in production at all.

For local testing against a real OIDC flow instead, `docker compose --profile mock-auth up mock-oauth2` starts a mock provider on `http://localhost:8090`; see [configuration.md](configuration.md#sign-in) for the provider settings.

## The authorization server for AI clients

AI clients follow the MCP authorization flow: they call `/mcp`, are told where the authorization server is, and sign the person in through it.

### Endpoints

| Endpoint | What it does |
|---|---|
| `GET /.well-known/oauth-protected-resource` (also at `…/mcp`) | Protected resource metadata (RFC 9728): the resource `<issuer>/mcp`, its authorization server and scope. |
| `GET /.well-known/oauth-authorization-server` | Authorization server metadata (RFC 8414). |
| `GET /authorize` | Starts sign-in and consent; answers with a single-use code. |
| `POST /token` | Exchanges a code or refreshes tokens. Only `authorization_code` and `refresh_token` are supported. |
| `POST /revoke` | Revokes a token (RFC 7009). |
| `POST /register` | Dynamic client registration (RFC 7591), only when enabled. |
| `POST /mcp` | The MCP endpoint; needs a bearer token with the `mcp` scope. |

### Rules every client follows

- **Authorization code with PKCE only.** `response_type` must be `code`, and PKCE with `S256` is required.
- **Exact redirect URIs.** The redirect URI must match one the client registered, character for character. The one exception is the port of a loopback address (RFC 8252): when the registered URI is `http` on `localhost`, `127.0.0.1` or `[::1]`, the client may use any port. The scheme, host, path and query must still match, and `localhost` and `127.0.0.1` are not interchangeable. `/token` requires the same URI as `/authorize`, port included.
- **Single-use codes** that expire after one minute. The response includes `iss` (RFC 9207).
- **One scope.** The only scope is `mcp`.
- **Audience-bound tokens.** If a client sends a `resource` (RFC 8707), it must be Neti's MCP endpoint, `<issuer>/mcp`.
- **Rotating refresh tokens.** Each refresh returns a new refresh token. Presenting one that was already used revokes every token from that sign-in, on every node.
- **Client authentication** at `/token` and `/revoke`: `client_secret_basic`, `client_secret_post`, or `none` for public clients.

Tokens are opaque (`neti_at_…`, `neti_rt_…`) and Neti stores only their hashes.

Before first-time setup is finished, `/authorize` answers "Neti isn't set up yet" and nobody can sign in.

### How clients get a client ID

A client is accepted in one of three ways. Neti looks them up in this order.

| Way | Client ID | Consent | Turned on by |
|---|---|---|---|
| Pinned in configuration | any ID you choose | skipped unless `RequireConsent` is set | listing it under `Neti:Auth:Clients` |
| Client ID metadata document | an https URL the client's vendor hosts | always | `Neti:Auth:ClientMetadataDocuments:Enabled` |
| Dynamic registration | issued by `/register` | always | `Neti:Auth:Registration:Enabled` |

By default only pinned clients are accepted. Which to turn on depends on the clients your people use; see [getting-started.md](getting-started.md#connect-a-first-ai-client).

#### Pinned clients

| Setting (under `Neti:Auth:Clients:<n>`) | Default | What it does |
|---|---|---|
| `ClientId` | required | Unique client ID. |
| `Name` | none | Shown on the consent page. |
| `GrantTypes` | required | `authorization_code`, and optionally `refresh_token`. |
| `RedirectUris` | required for `authorization_code` | Exact redirect URIs: https, or http only for localhost, with no fragment. The port of an http loopback URI is ignored. |
| `Scopes` | `mcp` | Scopes the client may request. |
| `RequireConsent` | `false` | Ask people to approve this client before it gets a code. |

Neti has no machine clients: every caller is a person who signs in, so a pinned client is public and uses `authorization_code` with PKCE. A pinned client with `client_credentials`, `SecretHash` or `Subject` stops Neti at startup.

For example, a desktop client with a loopback callback:

```
Neti__Auth__Clients__0__ClientId=desktop
Neti__Auth__Clients__0__GrantTypes__0=authorization_code
Neti__Auth__Clients__0__GrantTypes__1=refresh_token
Neti__Auth__Clients__0__RedirectUris__0=http://localhost:33418/callback
```

#### Client ID metadata documents

The client's ID is an https URL, and the document there describes the client. Neti fetches it only from the hosts you list, over https, from public addresses only, without following redirects, and caches the result.

The document must include the `authorization_code` grant, when it lists any. Other grant types in it are ignored: these clients can only use `authorization_code` and `refresh_token`. If a document is refused, the audit event `auth.authorize.denied` says why after `unknown_client`.

| Setting (under `Neti:Auth:ClientMetadataDocuments`) | Default | What it does |
|---|---|---|
| `Enabled` | `false` | Accept metadata document client IDs. |
| `AllowedHosts` | none | Hosts that may serve documents: exact names such as `claude.ai`, or subdomain wildcards such as `*.example.com`. Required when enabled; Neti refuses to start without it. |
| `CacheDuration` | 10 minutes | How long a fetched document, or a failure to fetch one, is reused. |
| `FetchTimeout` | 5 seconds | How long to wait for a document. |
| `MaxDocumentBytes` | 5120 | Largest document accepted, 256 to 65536. |

#### Dynamic registration

Clients register themselves at `/register`. Registration is never open: Neti refuses to start with it enabled unless at least one of `AllowedRedirectUris`, `AllowLoopbackRedirects` or `InitialAccessToken` is set.

| Setting (under `Neti:Auth:Registration`) | Default | What it does |
|---|---|---|
| `Enabled` | `false` | Turns on `/register`. |
| `AllowedRedirectUris` | none | Exact redirect URIs a registration may use, for example a hosted connector's callback. |
| `AllowLoopbackRedirects` | `false` | Also allow `http://localhost`, `127.0.0.1` and `[::1]` redirect URIs on any port, for local clients. |
| `InitialAccessToken` | none | When set, `/register` requires it as a bearer token. |
| `UnusedClientLifetime` | 30 days | A registration not used for this long expires; each use extends it. |

A registration may list 1 to 10 redirect URIs, every one allowed by the settings above. It must ask for the `authorization_code` grant, optionally with `refresh_token`; other grant types are left out of the registration. Registered clients are kept in Redis, or in Postgres without Redis, and are lost only in memory mode. `/register` is limited to 10 requests a minute per address, and every registration is audited as `auth.client.registered`.

### Consent

The first time a person uses a client from a metadata document or dynamic registration, Neti shows a consent page: the app's name, where its registration came from, the account they're signed in as, the access requested (`mcp`), and the address it will send them back to. It advises allowing only apps they started connecting themselves.

**Allow** is remembered for that person and client for `Neti:Auth:ConsentLifetime`. **Deny** sends the client an error. Both are audited (`auth.consent.granted`, `auth.consent.denied`). Pinned clients skip consent unless `RequireConsent` is set.

### Token and session lifetimes

| Setting | Default | What it controls |
|---|---|---|
| `Neti:Auth:AccessTokenLifetime` | 1 hour | How long an AI client's access token works. |
| `Neti:Auth:RefreshTokenLifetime` | 30 days | A refresh token unused this long expires. |
| `Neti:Auth:SessionMaxLifetime` | 90 days | Absolute limit on a sign-in: after this long, refreshing stops and the person signs in again. Must be at least `RefreshTokenLifetime`. |
| `Neti:Auth:ConsentLifetime` | 90 days | How long consent to a client is remembered. |
| `Neti:Auth:Administrators:SessionLifetime` | 8 hours | How long an admin sign-in lasts. It is not extended by activity. |
| `Neti:Auth:AccountSessionLifetime` | 8 hours | How long an account page sign-in lasts. It is not extended by activity. |
| `Neti:Auth:TokenCacheDuration` | 30 seconds | How long a checked access token is served from cache. This bounds how late a revocation takes effect. |
| `Neti:Admin:FreshSignInWindow` | 10 minutes | How recent an admin sign-in must be for [sensitive actions](#fresh-sign-in-for-sensitive-actions). |

Setting `Neti:Security:Level` to `Hardened` or `Private` shortens the first six by default; see [operations.md](operations.md#security-level-and-posture) and [security.md](security.md#level-3-hardened).

### Revocation

- **By the client.** `POST /revoke` always answers 200, and revokes only tokens issued to the calling client. Revoking a refresh token revokes every token from that sign-in.
- **Refresh token reuse.** A refresh token presented a second time revokes every token from that sign-in.
- **By an administrator.** See [Signing out everywhere](#signing-out-everywhere).
- **Removing or turning off an identity provider** signs out everyone who signed in with it.

With Redis, a revocation on one node applies on every node at once.

## Admin sign-in

Administrators sign in at `/admin/signin` with the same providers and rules. Neti admits owners and anyone holding a role. Someone who signs in without a role is told so, and is signed in to the account pages instead.

Owners are named in `Neti:Auth:Administrators` (listed `Subjects` such as `entra:<object id>`, or `Claims` rules such as a group), or become owner through first-time setup. Owners named in configuration can't be changed in the admin, so naming one and restarting always restores access. Roles and permissions are covered in [admin.md](admin.md).

## Account pages

People who use Neti, not only administrators, have a few pages of their own under `/account`. They sign in at `/account/signin` with the same providers and rules.

| Page | What it's for |
|---|---|
| `/account/connections` | Lists the servers that act as each person with their own account, with each one's status, and lets them connect, reconnect, disconnect and sign out. `/account` opens it. |
| `/account/connections/<server>/connect` | The link an AI client gives when a server needs connecting. It connects whoever is signed in to the account pages in that browser, so a forwarded link can't attach someone else's account. See [servers.md](servers.md). |
| `/account/approvals/<id>` | Where a person confirms a held tool call, or follows an approval's status. See [approvals.md](approvals.md). |

Account sign-ins last `Neti:Auth:AccountSessionLifetime`.

## Signing out everywhere

An administrator with the Access: Manage access permission can act on any person from their page under **Access → People**:

- **End this sign-in** or **End all** for one client, when one device is lost and you can tell which sign-in is its;
- **Sign out everywhere**, which revokes every AI client token the person holds and ends their admin and account page sign-ins within a minute; they can sign in again;
- **Revoke all access**, which also disconnects their accounts at backend servers and ends their approvals.

An administrator can also sign themselves out everywhere from their own page, and is signed out of the admin straight away. Each action needs a fresh sign-in and is audited. When and how to use each is in [security.md](security.md#offboarding-and-lost-devices).

A person who has been signed out everywhere signs in again as usual; their AI clients ask them to the next time they use Neti.

## Fresh sign-in for sensitive actions

Some admin actions need a sign-in from the last `Neti:Admin:FreshSignInWindow` (10 minutes by default), so a session left open or borrowed can't make them:

- making or removing an owner;
- changing or deleting a role;
- ending someone's sign-ins, signing someone out everywhere, or revoking their access;
- changing or deleting sign-in providers;
- adding or deleting an MCP server;
- weakening approvals or the approval policy;
- weakening prompt security, for the gateway or a server.

When the sign-in is older, Neti offers to sign in again and then returns to the same page, where the person repeats the action. The new sign-in asks the identity provider to prompt for credentials even if the person has a session there (`prompt=login` and `max_age=0` for OpenID Connect providers).

Confirming a held tool call on `/account/approvals/<id>` likewise needs an account sign-in from the last 10 minutes.
