# Audit trail

Neti records every MCP tool call, sign-in, token decision, approval, prompt security detection and admin change as an audit event. Events are written to the `audit` schema in Postgres, which is the system of record, where a database trigger keeps them from being changed or deleted early. Administrators search and download them on the **Audit log** page, and Neti ships them onward, in order and at least once, to destinations added in the admin (a webhook or an OpenTelemetry collector) and to exporters configured under `Neti:Audit:Exports` (OTLP, a file, or standard output), so the record also lives in your SIEM or log platform.

## What an event records

| Field | Exported as | What it holds |
|---|---|---|
| Id | `id` | A number that increases with each event. Exports are delivered in this order. |
| Time | `time` | When the action happened (UTC). |
| Action | `action` | What happened, as a dotted name such as `mcp.tool.call`. |
| Outcome | `outcome` | `Success` (it completed), `Failure` (it ran and failed, or a change was refused) or `Denied` (it was refused before it ran). |
| Actor | `actor` | The signed-in person's subject, when there is one. |
| Actor name | `actor_name` | A readable name for them, usually an email address. |
| Client | `client_id` | The OAuth client that acted for them (for approval events, the name the AI client gave itself). |
| Target | `target` | What was acted on: a tool (`<server>__<tool>`), a server, a person, a channel. |
| Reason | `reason` | A short explanation or reason code, such as `approval_pending`, `server_timeout` or a before-and-after description of a change. |
| Duration | `duration_ms` | How long the action took, where measured (tool calls). |
| Trace | `trace_id` | The W3C trace id of the request, to match with your traces. |
| Client address | `client_ip` | The address of the request behind the event, as Neti sees it after trusted proxy headers. |

Events never carry secrets or raw tool arguments. Approval events do quote their risk reasons, which can name an argument field or a command found in a script.

**Client addresses.** Behind a reverse proxy, set `Neti:ForwardedHeaders:KnownProxies` or `KnownNetworks`, or every event shows the proxy's address. When an AI client's connector runs in its vendor's cloud, as the hosted connectors in Claude, ChatGPT and Copilot do, tool calls arrive from the vendor's servers and carry their address, not the person's. Sign-ins and admin changes still come from the person's own browser. See [security.md](security.md).

### Main action families

| Prefix | Covers | Examples |
|---|---|---|
| `mcp.` | Tool calls through the gateway | `mcp.tool.call`, `mcp.rate_limited` |
| `auth.` | OAuth for AI clients and sign-in providers | `auth.authorize`, `auth.token.issued`, `auth.token.denied`, `auth.family.revoked`, `auth.session.revoked`, `auth.client.registered`, `auth.provider.changed` |
| `admin.`, `account.` | Signing in to the admin and to account pages | `admin.signin`, `admin.signin.denied`, `admin.signout`, `account.signin` |
| `access.` | Roles, groups, owners and who may use which server and tool | `access.role.changed`, `access.server.groups`, `access.tool.override`, `access.person_revoked` |
| `registry.` | MCP servers added, changed or removed | `registry.server.created`, `registry.server.updated` |
| `gateway.` | Gateway operations | `gateway.server.reconnect` |
| `connections.` | People's accounts at backend servers, and Neti's own sign-in to them | `connections.connected`, `connections.refresh.failed`, `connections.server_token.failed`, `connections.disconnected` |
| `approval.` | Requests, decisions, policy and notifications | `approval.requested`, `approval.approved`, `approval.used`; see [Approvals](approvals.md#audit-events) |
| `promptsecurity.` | Detections, triage and settings | `promptsecurity.detection`, `promptsecurity.mode.changed`; see [Prompt security](prompt-security.md#audit-events) |
| `audit.` | The audit trail itself | `audit.downloaded`, `audit.purged`, `audit.destination.created` |
| `network.` | Requests refused by Neti's network allowlists | `network.refused` |

Every tool call produces one `mcp.tool.call` event, whether it ran, failed or was refused, with its duration. A call refused before it ran is `Denied` with a reason code; a call that ran on an approval names the approval in its reason. The Audit log page shows reason codes as plain sentences.

Admin changes are recorded whether they succeed or are refused (outcome `Failure`, with the reason), and a save that changes nothing isn't recorded.

## Append-only

With Postgres, `audit.events` is append-only in the database itself. Triggers on the table refuse:

- any update to an event;
- deleting an event younger than 30 days;
- truncating the table.

The refusal is a database error (`insufficient_privilege`), whatever application or person tries it. Neti's own retention can therefore never delete anything younger than 30 days.

The table's owner can still drop the triggers. To take that out of Neti's reach, run Neti as a database role that doesn't own the `audit` schema, and apply migrations (`Neti migrate`) with the owning role. [security.md](security.md) lists this at the Standard level. Copying events to a destination outside Neti also protects the record from someone with full control of the database.

## Searching the audit log

The **Audit log** page needs **Audit: Read the audit log**. Its header shows how many events the trail holds, since when, and how long they're kept.

Filters, which all combine:

| Filter | Matches |
|---|---|
| Time range | Last 24 hours, last 7 days, last 30 days or any time, or From and To dates (UTC; To is inclusive). |
| Action | Any part of the action name, for example `tool.call`, `approval.` or `promptsecurity`. |
| Who | Any part of the actor's subject or name. |
| Target, client, reason or address | Any part of the target, client id, reason or client address. |
| Outcome | Success, Failure or Denied. |
| Hide approval holds | On by default. Hides tool calls held for an approval, or cancelled or withdrawn by the person who made them (`approval_pending`, `approval_cancelled`, `approval_withdrawn`), and calls where the server asked the person a question first (`input_requested`), which otherwise appear for every held call. |

Text filters ignore case. The address bar holds the filters, so you can bookmark or share a view. Open an event to see all its fields. Other pages link here with filters already set, for example from an approval request or a detection.

AI clients can search the trail too, through Neti's own `neti__search_audit` and `neti__audit_summary` tools, for people whose roles allow it; see [Gateway](gateway.md).

## Downloading

**Download** on the Audit log page, with **Audit: Download audit events**, gives every event matching the current filters, oldest first:

- **CSV, for spreadsheets.** Cells a spreadsheet would run as a formula (starting with `=`, `+`, `-`, `@`, a tab or a carriage return) are prefixed with `'`.
- **JSON Lines, for tools.** One event per line.

Each download is itself audited as `audit.downloaded`, with the format and filters in its reason.

## Retention

| Setting | Default | What it does |
|---|---|---|
| `Neti:Audit:RetentionDays` | 0 | 0 keeps events forever. Otherwise events older than this many days are deleted. Must be 0 or at least 30; anything else stops Neti at startup. |

Retention runs a minute after startup and then hourly, on one node at a time. It deletes events older than the retention period in batches, but never an event that an enabled exporter or destination hasn't delivered yet: a destination that is down holds back retention until it catches up. Paused destinations and disabled exporters don't hold it back. Each run that deletes anything is audited as `audit.purged` with the count.

Detections in prompt security have their own retention; see [Prompt security](prompt-security.md#settings).

## Destinations

Destinations are added on **Audit log → Destinations**, with **Audit: Manage destinations**, and take effect on every node within seconds without a restart. Anyone with **Audit: Read the audit log** can see their status.

| Kind | Sends |
|---|---|
| Webhook | Batches of up to 100 events POSTed as JSON. Any 2xx answer counts as delivered. |
| OpenTelemetry | OpenTelemetry logs over OTLP/HTTP (JSON, gzip) to a collector, in batches of up to 500. Enter the collector's base URL; logs go to `/v1/logs` under it. Through a collector this reaches Elastic, Splunk, Microsoft Sentinel, Datadog, Grafana and most SIEMs. |

### Adding a destination

1. Choose **Add destination**, give it a name (up to 60 characters, for example "SIEM webhook") and choose what it sends.
2. Enter the URL (http or https, without credentials or a fragment). It must be at a public address; see [Private addresses](#private-addresses).
3. For a webhook, generate a signing secret and copy it into the receiver now: it isn't shown again. Without one, the receiver can't tell a request came from Neti.
4. Optionally add request headers, one per line as `Name: value` (for example `Authorization: Bearer ...`), up to 10. Headers Neti sets itself can't be overridden.
5. Optionally limit it to actions starting with some prefixes, comma-separated (for example `promptsecurity, approval`), up to 20. Empty sends every event.
6. Choose whether to **Also send every event already recorded**, or only events from now on.
7. Save, then choose **Test**.

Secrets and headers are stored encrypted with `Neti:Secrets:Keys` and never shown again; only header names are shown. Renaming a destination keeps its place in the trail. **Send events (untick to pause)** pauses it; it catches up when resumed. Deleting it stops sending on every node and forgets how far it got: events already delivered stay where they are, and adding it again starts from now. Changes are audited as `audit.destination.created`, `audit.destination.changed` and `audit.destination.deleted`.

**Test** sends one `audit.destination.test` event straight to the destination and reports the answer within 15 seconds. The test event isn't part of the trail and doesn't move the destination's position.

### Private addresses

Destinations added in the admin reach only public addresses. Neti refuses to save one whose host is, or resolves only to, a loopback, private, link-local or other internal address, and checks again on every send, because a name can resolve somewhere else later. A send refused this way fails like any other, with the reason as the destination's last error. Destinations also ignore any outbound HTTP proxy configured for Neti.

To send to a collector on your own network, set `Neti:Audit:AllowPrivateDestinations` to `true`. Then anyone who can manage destinations can make Neti send audit events, with the headers they enter, to any address Neti can reach, so grant **Audit: Manage destinations** accordingly.

[Configured exporters](#configured-exporters) aren't limited this way: they're set by whoever runs Neti, who chooses where they send.

### Webhook format and signature

Each request body is:

```json
{"source":"neti","delivery":"<delivery id>","events":[{"log_type":"neti.audit","id":123,"time":"...","action":"mcp.tool.call","outcome":"Success", "...": "..."}]}
```

Every request carries `X-Neti-Delivery` and `X-Neti-Timestamp`. With a signing secret it also carries `X-Neti-Signature: sha256=<hex>`, the HMAC-SHA256 of `<timestamp>.<raw body>` keyed with the secret. Receivers should check it in constant time and reject old timestamps. Redirects are not followed.

### OpenTelemetry format

Each event is one log record. The JSON event is the body, and its fields are attributes: `event.name=neti.audit`, `neti.audit.id`, `neti.audit.action`, `neti.audit.outcome`, `user.id`, `user.name`, `neti.audit.client_id`, `client.address`, `neti.audit.target`, `neti.audit.reason` and `neti.audit.duration_ms`. The resource carries `service.name=neti`, the version, the instance and the host name. If the collector reports a partial success, the batch counts as delivered and the rejected count is shown as the destination's last error.

### Delivery

Destinations and configured exporters deliver the same way:

- **In order.** Events are read in id order and the destination's position (its checkpoint, kept in the database) only moves forward after the destination accepts a batch.
- **At least once.** A batch that fails is sent again, so receivers should ignore event ids they have already seen. Restarts and outages lose nothing.
- **Gaps.** Ids are handed out when a node starts writing an event, so an event committed a moment later by another node can leave a brief gap. The sender stops at a gap and waits up to a minute for it to fill before treating it as a rolled-back write and moving on.
- **One node per destination.** With several nodes, one node at a time ships each destination: it holds a lease on the destination's checkpoint, renewed as it works. If it stops, another node takes over within 30 seconds; a node that shuts down cleanly hands over at once.
- **Retries.** A failed send is retried after 1 second, doubling up to every 60 seconds, until it succeeds. Each send waits up to 30 seconds for an answer.
- **Filtered destinations.** Events outside a destination's action prefixes count as delivered without being sent.

### Status and failures

The Destinations tab lists configured exporters and destinations together:

| Column | Shows |
|---|---|
| Name | The name, the kind, "from configuration" for configured exporters, and any action prefixes. |
| Sends to | The address, without its query or secrets. |
| Status | **Paused**, **Waiting for events** (nothing delivered yet), **Delivering**, or **Failing (n)** with the number of failures in a row and the last error. A webhook's error can include the start of the receiver's answer. |
| Waiting | Events recorded but not yet delivered. |
| Processed | Events delivered so far. |
| Last delivery | When it last delivered, and from which node. |

When any destination is failing, the Audit log page shows a banner, and the tab title counts the failing ones. Events keep waiting until the destination answers again, so fix the receiver or its credentials and delivery resumes by itself.

## Configured exporters

Exporters configured under `Neti:Audit:Exports` are read at startup and checked then; an invalid one stops Neti. They may send to any address, including private ones, since only whoever runs Neti can set them. Each is a numbered entry (`Neti:Audit:Exports:0`, `Neti:Audit:Exports:1`, ...). In environment variables, replace each `:` with `__`, for example `Neti__Audit__Exports__0__Type=otlp`.

| Setting | Default | What it does |
|---|---|---|
| `Name` | required | 1 to 32 lowercase letters, digits or dashes, unique. It names the exporter's checkpoint, so renaming it starts over. |
| `Type` | required | `otlp`, `file` or `stdout`. |
| `Enabled` | true | false stops it without forgetting its position. |
| `ExportExisting` | false | On first start, also ship events recorded before the exporter existed. Otherwise it starts from the newest event. |
| `BatchSize` | 500 | Events per batch, 1 to 5000. |
| `PollInterval` | 1 second | How often an idle exporter looks for new events. |

**`otlp`**: OpenTelemetry logs over OTLP/HTTP, in the format described under [OpenTelemetry format](#opentelemetry-format).

| Setting | Default | What it does |
|---|---|---|
| `Otlp:Endpoint` | `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` (a full URL), or `OTEL_EXPORTER_OTLP_ENDPOINT` (a base URL) | The receiver's base URL, for example `http://otel-collector:4318`; logs go to `/v1/logs` under it. |
| `Otlp:Headers:<name>` | `OTEL_EXPORTER_OTLP_LOGS_HEADERS` or `OTEL_EXPORTER_OTLP_HEADERS` | Request headers, such as an authorization header. |
| `Otlp:Compression` | true | gzip request bodies. |
| `Otlp:CaCertificatePath` | none | A PEM bundle of CA certificates to trust instead of the system store. |
| `Otlp:ClientCertificatePath`, `Otlp:ClientKeyPath` | none | A PEM client certificate and key for mutual TLS. Set both or neither. |

**`file`**: JSON Lines, one event per line, written by whichever node leads the exporter.

| Setting | Default | What it does |
|---|---|---|
| `File:Path` | required | The file to write. |
| `File:MaxFileBytes` | 100 MiB | The file is rotated before it would grow past this (at least 1 MiB). Rotated files are named with their rotation time. |
| `File:RetainedFiles` | 30 | Rotated files kept; older ones are deleted. |
| `File:FlushToDisk` | true | fsync after every batch, so an event counted as delivered survives a crash. |

**`stdout`**: JSON Lines with `"log_type":"neti.audit"`, for container log pipelines.

| Setting | Default | What it does |
|---|---|---|
| `Stdout:Stream` | `stdout` | `stdout` or `stderr`. |

For example, to send everything to a collector and keep a local file:

```
Neti__Audit__Exports__0__Name=collector
Neti__Audit__Exports__0__Type=otlp
Neti__Audit__Exports__0__Otlp__Endpoint=https://otel.example.com:4318
Neti__Audit__Exports__0__ExportExisting=true
Neti__Audit__Exports__1__Name=local-file
Neti__Audit__Exports__1__Type=file
Neti__Audit__Exports__1__File__Path=/var/log/neti/audit.jsonl
```

Configured exporters appear on the Destinations tab, marked "from configuration", with the same status columns, and are delivered as described under [Delivery](#delivery).

## In memory mode

Without `ConnectionStrings:Postgres`, Neti runs in memory mode and keeps the trail in a throwaway SQLite database that is created empty at every start. The Audit log page, its filters, downloads, destinations and configured exporters all work, and the page says the trail lasts only until Neti stops. But:

- every event is lost when Neti stops;
- the append-only triggers don't exist;
- event ids start again from 1 after a restart, and destinations and exporters forget their positions, so a receiver that ignores repeated ids may drop events from a later run.

Use memory mode only to try Neti out. See [Operations](operations.md) for the database levels.

## Permissions

| Permission | Shown as | Allows |
|---|---|---|
| `audit.read` | Audit: Read the audit log | Search the audit log and see destination status. |
| `audit.download` | Audit: Download audit events | Download events as CSV or JSON Lines. |
| `audit.destinations.manage` | Audit: Manage destinations | Add, change, test and delete destinations. |

## Audit events about the trail

| Action | Recorded when |
|---|---|
| `audit.downloaded` | Someone downloaded events; the reason gives the format and filters. |
| `audit.purged` | Retention deleted events; the reason gives the count and period. |
| `audit.destination.created`, `audit.destination.changed`, `audit.destination.deleted` | A destination was added, changed or removed. |
