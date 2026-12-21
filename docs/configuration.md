# Configuration

How to give Neti its settings, where secrets go, and the settings most installations touch. Each setting is described in full on the page linked beside it.

## Setting names

Neti reads standard .NET configuration. These docs write setting names with `:` between sections, such as `Neti:Auth:Issuer`, and list items by index, such as `Neti:Secrets:Keys:0:Key`. Where a name can't contain `:`, as in environment variables and secret file names, write each `:` as `__` (two underscores): `Neti__Auth__Issuer`, `Neti__Secrets__Keys__0__Key`.

Durations are written as `hh:mm:ss` or `d.hh:mm:ss`, for example `00:15:00` for 15 minutes or `7.00:00:00` for 7 days.

## Where settings come from

Neti reads these sources in order; a later source overrides an earlier one for the same setting:

1. `appsettings.json` in the application folder (shipped defaults).
2. `dotnet user-secrets`, only when `ASPNETCORE_ENVIRONMENT` is `Development`.
3. Secret files: one file per setting in `/run/secrets`, or in the folder named by the `NETI_SECRETS_DIR` environment variable. A missing folder is ignored.
4. Environment variables.
5. Command-line arguments, such as `--Neti:Auth:Issuer=https://neti.example.com`.

### Environment variables

Suited to settings that aren't secret.

```
Neti__Auth__Issuer=https://neti.example.com
Neti__Secrets__Keys__0__Id=k1
ConnectionStrings__Redis=redis:6379
```

### Secret files (Docker and Kubernetes)

Suited to passwords, keys and client secrets. Each file is named after a setting, with `__` for each `:`, and holds only the value; a trailing newline is ignored. Docker and Kubernetes mount secrets as such files:

- **Docker Compose**: list the file under the top-level `secrets:` and under the service's `secrets:`. Compose mounts it at `/run/secrets/<name>`. The repository's `docker-compose.yml` does this for the Postgres connection string and the secrets key; see [getting-started.md](getting-started.md#run-with-docker-compose).
- **Kubernetes**: mount a Secret as a volume and point `NETI_SECRETS_DIR` at it. Use a folder of its own rather than `/run/secrets`, which Kubernetes uses for the service account token:

  ```yaml
  volumes:
    - name: neti-secrets
      secret:
        secretName: neti
  containers:
    - name: neti
      env:
        - name: NETI_SECRETS_DIR
          value: /etc/neti/secrets
      volumeMounts:
        - name: neti-secrets
          mountPath: /etc/neti/secrets
          readOnly: true
  ```

  where the Secret has keys such as `ConnectionStrings__Postgres` and `Neti__Secrets__Keys__0__Key`.

The container runs as the `neti` user, so the files must be readable by it.

### `dotnet user-secrets` (development)

When you run Neti from source in `Development` (`dotnet run --project src/Neti.Host` uses a launch profile that sets it), it reads the user secrets of the `src/Neti.Host` project. They are kept in your user profile, outside the checkout:

```bash
dotnet user-secrets set "Neti:Auth:Issuer" "http://localhost:8080" --project src/Neti.Host
dotnet user-secrets set "Neti:Secrets:Keys:0:Id" "k1" --project src/Neti.Host
dotnet user-secrets set "Neti:Secrets:Keys:0:Key" "$(openssl rand -base64 32)" --project src/Neti.Host
dotnet user-secrets list --project src/Neti.Host
```

User secrets use `:` in names. See [development.md](development.md#running-locally).

## What is secret

Keep these out of environment variables, Compose files and source control; give them as secret files or from a secrets manager:

| Setting | Why |
|---|---|
| `ConnectionStrings:Postgres` | holds the database password |
| `Neti:Secrets:Keys:<n>:Key` | decrypts every secret Neti stores |
| `Neti:Auth:Providers:<n>:ClientSecret` | identity provider client secrets set in configuration |
| `Neti:Auth:Registration:InitialAccessToken` | lets clients register themselves |
| `Neti:Auth:DevSignIn:Password` | development sign-in passphrase |
| `Neti:Setup:Code` | the first-time setup code, if you choose it yourself |
| `Neti:Audit:Exports:<n>:Otlp:Headers:<name>` | collector credentials, such as an `Authorization` header |

## Settings

### Storage

| Setting | What it does | Details |
|---|---|---|
| `ConnectionStrings:Postgres` | Everything Neti keeps, one schema per module, for example `Host=postgres;Database=neti;Username=neti;Password=...`. Without it Neti runs in memory mode and forgets everything when it stops. Development migrates at startup; elsewhere run `Neti migrate` as a job before starting Neti (Docker Compose does). | [operations.md](operations.md#database-and-migrations) |
| `ConnectionStrings:Redis` | Optional; needed for more than one node. Redis 7.2 or later. When set, Redis is the shared second-level cache, holds access-token grants, and carries broadcast messages between nodes. | [operations.md](operations.md#redis-and-running-several-nodes) |

### Server

| Setting | What it does | Details |
|---|---|---|
| `Neti:Auth:Issuer` | Public base URL of this server: the OAuth issuer, and the MCP resource is `<issuer>/mcp`. Must be https unless it is a loopback address. Required. | [getting-started.md](getting-started.md#required-settings) |
| `Neti:Secrets:Keys:<n>:Id`, `Key` | Keys that encrypt the secrets Neti stores: client secrets of identity providers added in the admin or the setup wizard, server API keys and client secrets, people's tokens for per-user OAuth servers, and secrets of audit destinations and notification channels. Generate a key with `openssl rand -base64 32`. The first key encrypts; put a new key first to rotate, and keep the old ones until no data uses them. | [operations.md](operations.md#backups) |
| `Neti:ForwardedHeaders:KnownProxies:<n>`, `KnownNetworks:<n>` | Reverse proxies whose `X-Forwarded-For` and `X-Forwarded-Proto` Neti trusts. Only loopback is trusted by default, so behind a proxy on another address list it, or its network, or Neti sees the proxy's address for every request and per-person rate limits share one bucket. | [operations.md](operations.md#reverse-proxy-and-forwarded-headers) |
| `LOG_FORMAT` | `text` or `json`. `json` is the default in the container image. | [operations.md](operations.md#logging) |
| `NETI_SECRETS_DIR` | Folder to read secret files from instead of `/run/secrets`. Set it as an environment variable. | [above](#secret-files-docker-and-kubernetes) |

### Sign-in

| Setting | What it does | Details |
|---|---|---|
| `Neti:Auth:Providers:<n>:...` | Upstream identity providers people sign in with at `/authorize`. Several may be configured; Neti then shows a chooser. Register each provider's callback as `<issuer>/signin/<Name>`. People's IDs become `<Name>:<user id>`. | [sign-in.md](sign-in.md#identity-providers-in-configuration) |
| `Neti:Auth:DevSignIn:Enabled`, `Password` | Development only (refused unless `ASPNETCORE_ENVIRONMENT` is `Development`): sign in as any email with a passphrase. | [sign-in.md](sign-in.md#development-sign-in) |
| `Neti:Setup:Code` | With no administrators configured, Neti prints a one-time setup code in its log at first start, to be entered at `/admin/setup`. Set this to choose the code yourself, for example from a secret store. | [getting-started.md](getting-started.md#the-setup-code) |
| `Neti:Auth:Administrators:Subjects:<n>` | Owners of the admin interface, by ID (`<provider>:<id>`). Configured owners skip first-time setup. | [admin.md](admin.md#owners) |
| `Neti:Auth:Administrators:Claims:<n>:Claim`, `Values:<n>` | Owners by claim rule, such as an Entra group. | [admin.md](admin.md#owners) |
| `Neti:Admin:Enabled` | `false` leaves the admin interface out of this deployment, for example on public gateway nodes. | [admin.md](admin.md#turning-the-admin-interface-off) |

Identity provider examples. Microsoft Entra ID in one tenant, identified by object ID, limited to members of one group (needs the groups claim on the app registration):

```
Neti__Auth__Providers__0__Name=entra
Neti__Auth__Providers__0__DisplayName=Microsoft
Neti__Auth__Providers__0__Type=oidc
Neti__Auth__Providers__0__Authority=https://login.microsoftonline.com/<tenant id>/v2.0
Neti__Auth__Providers__0__SubjectClaim=oid
Neti__Auth__Providers__0__ClientId=<application id>
Neti__Auth__Providers__0__RequiredClaims__0__Claim=groups
Neti__Auth__Providers__0__RequiredClaims__0__Values__0=<group object id>
```

with the client secret in a secret file named `Neti__Auth__Providers__0__ClientSecret`. For several Entra tenants, use the authority `https://login.microsoftonline.com/organizations/v2.0` plus a rule on `tid` listing the tenants:

```
Neti__Auth__Providers__0__RequiredClaims__1__Claim=tid
Neti__Auth__Providers__0__RequiredClaims__1__Values__0=<tenant id>
```

Any other OpenID Connect provider (Google, Okta, Auth0, Keycloak and others), by issuer URL:

```
Neti__Auth__Providers__1__Name=google
Neti__Auth__Providers__1__Type=oidc
Neti__Auth__Providers__1__Authority=https://accounts.google.com
Neti__Auth__Providers__1__ClientId=<client id>
Neti__Auth__Providers__1__AllowedEmailDomains__0=example.com
```

A plain OAuth2 provider with no ID token, whose identity comes from the user info JSON:

```
Neti__Auth__Providers__2__Name=github
Neti__Auth__Providers__2__Type=oauth2
Neti__Auth__Providers__2__AuthorizationEndpoint=https://github.com/login/oauth/authorize
Neti__Auth__Providers__2__TokenEndpoint=https://github.com/login/oauth/access_token
Neti__Auth__Providers__2__UserInfoEndpoint=https://api.github.com/user
Neti__Auth__Providers__2__ClientId=<client id>
Neti__Auth__Providers__2__SubjectClaim=id
Neti__Auth__Providers__2__NameClaim=login
```

A local mock provider, started with `docker compose --profile mock-auth up mock-oauth2`; the path segment is the tenant (`tid`):

```
Neti__Auth__Providers__3__Name=mock
Neti__Auth__Providers__3__Type=oidc
Neti__Auth__Providers__3__Authority=http://localhost:8090/<tenant id>
Neti__Auth__Providers__3__ClientId=neti
Neti__Auth__Providers__3__ClientSecret=mock
```

### AI clients

| Setting | What it does | Details |
|---|---|---|
| `Neti:Auth:Clients:<n>:...` | Pinned OAuth clients. Every caller is a person who signs in, so a pinned client is public and uses `authorization_code` with PKCE; machine clients (`client_credentials`) aren't supported. | [sign-in.md](sign-in.md#pinned-clients) |
| `Neti:Auth:Registration:...` | Dynamic client registration at `/register`, for MCP clients that register themselves. Never open: allow only known redirect URIs, loopback for desktop tools, or require an initial access token. | [sign-in.md](sign-in.md#dynamic-registration) |
| `Neti:Auth:ClientMetadataDocuments:...` | Client ID metadata documents: a `client_id` that is an https URL Neti fetches, from the listed hosts only. | [sign-in.md](sign-in.md#client-id-metadata-documents) |

```
Neti__Auth__Registration__Enabled=true
Neti__Auth__Registration__AllowedRedirectUris__0=https://claude.ai/api/mcp/auth_callback
Neti__Auth__Registration__AllowedRedirectUris__1=https://claude.com/api/mcp/auth_callback
Neti__Auth__Registration__AllowLoopbackRedirects=true
Neti__Auth__ClientMetadataDocuments__Enabled=true
Neti__Auth__ClientMetadataDocuments__AllowedHosts__0=claude.ai
```

### Backend servers

| Setting | What it does | Details |
|---|---|---|
| `Neti:Connections:AllowPrivateAuthorizationServers` | Per-user OAuth servers name their own authorization server; Neti reaches it only at a public address unless this is set (an internal identity provider, or a local mock). | [servers.md](servers.md#discovery) |
| `Neti:Connections:AllowedAuthorizationServers:<n>` | Recommended: the only authorization servers backends may send people to. Unset accepts any. | [servers.md](servers.md#discovery) |

### Prompt security and audit

| Setting | What it does | Details |
|---|---|---|
| `Neti:PromptSecurity:DetectionRetention` | How long detections are kept (default 90 days). | [prompt-security.md](prompt-security.md#settings) |
| `Neti:Audit:Exports:<n>:...` | Audit exports; Postgres stays the system of record. Types: `otlp`, `file`, `stdout`. | [audit.md](audit.md#configured-exporters) |

```
Neti__Audit__Exports__0__Name=otel
Neti__Audit__Exports__0__Type=otlp
Neti__Audit__Exports__0__Otlp__Endpoint=http://otel-collector:4318
Neti__Audit__Exports__1__Name=file
Neti__Audit__Exports__1__Type=file
Neti__Audit__Exports__1__File__Path=/var/log/neti/audit.jsonl
Neti__Audit__Exports__2__Name=stdout
Neti__Audit__Exports__2__Type=stdout
```

with an OTLP `Authorization` header in a secret file named `Neti__Audit__Exports__0__Otlp__Headers__Authorization`.

Security hardening settings, such as token lifetimes, network allowlists and rate limits, are listed in [security.md](security.md#settings-reference).
