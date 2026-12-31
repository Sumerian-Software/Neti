# The admin interface

The admin interface at `/admin` is where you run Neti day to day: add MCP servers, decide who can use them, review approvals and prompt security detections, and read the audit log. Every page and action needs a permission, granted through roles; owners hold all of them. This page covers who can open the interface, what each page is for, the permissions behind it, and the safeguards around high-impact changes.

## Who can open it

People sign in at `/admin/signin` with the same identity providers and allow rules they use for AI clients (see [sign-in.md](sign-in.md)). Neti then admits:

- **Owners.** The people named in `Neti:Auth:Administrators` (listed subjects such as `entra:<object id>`, or claim rules such as an Entra group), the person who claimed Neti during first-time setup, and anyone an owner has made an owner since.
- **Anyone holding a role** with at least one permission.

Everyone else is refused, and the refusal is audited. The admin sign-in lasts at most `Neti:Auth:Administrators:SessionLifetime` (8 hours by default).

Permissions are resolved on every page load and every action, not stored in the sign-in cookie. Changing or deleting a role applies to open sessions at their next action. Pages and menu items a person's roles don't cover are hidden, and a page opened directly says which permission it needs. Changes are also checked on the server side, whoever sends them: a change without the permission is refused and audited as `Denied` with `missing permission <name>`.

`/admin` can be limited to your own networks with `Neti:Network:Admin:AllowedNetworks`; see [security.md](security.md#network-allowlists).

## Pages

| Page | Path | Needs | What it's for |
|---|---|---|---|
| Dashboard | `/admin` | any permission except `approvals.confirm.own` | What needs attention, setup checklist and security posture (owners) |
| MCP servers | `/admin/servers` | `servers.read` | Servers, their health and tools; see [servers.md](servers.md) |
| Prompt security | `/admin/prompt-security` | `security.read` | Modes, rules and detections; see [prompt-security.md](prompt-security.md) |
| Approvals | `/admin/approvals` | `approvals.read` | Requests, decisions, policy and notification channels; see [approvals.md](approvals.md) |
| Sign-in | `/admin/identity` | `signin.manage` | Identity providers and who may sign in; see [sign-in.md](sign-in.md) |
| Access | `/admin/access` | `access.read` | Access groups and people; see [access.md](access.md) |
| Roles | `/admin/roles` | `roles.read` or `roles.manage` | Owners, roles and who holds them |
| Audit log | `/admin/audit` | `audit.read` | Every recorded event, downloads and destinations; see [audit.md](audit.md) |

A page someone can read but not change shows a note naming the permission they'd need to change it.

### Dashboard

The dashboard opens with your roles (or that you're an owner) and a row of counts for the last 24 hours. Each count links to the page that explains it. Which counts appear depends on your permissions:

| Item | Shown with | Counts |
|---|---|---|
| Refused tool calls | `audit.read` | Tool calls refused by Neti, not counting calls held for approval |
| Refused sign-ins and admin actions | `audit.read` | Other refusals: sign-ins, tokens, admin changes |
| Failed tool calls | `audit.read` | Tool calls that returned an error or got no answer |
| Failing destinations | `audit.read` | Enabled audit destinations whose last delivery failed, or a warning that there is no destination and events stay only in Neti |
| Open detections | `security.read` | Prompt security detections not yet triaged |
| Waiting for your approval | `approvals.decide` | Approval requests you can decide |
| Notification channels failing | `approvals.read` | Approval channels that are failing, marked as an error when none is delivering, and failing channels that are told only about detections |
| Failing servers | `servers.read` | Enabled servers whose latest call in the last hour failed because the server didn't answer |

With `audit.read`, a table below lists up to 15 of the most recent refused or failed tool calls, with a link to all of them in the audit log.

If the development sign-in is configured, a banner warns that anyone with its passphrase can sign in as anyone.

**Setup checklist (owners).** Until both steps are done or an owner hides it, owners see a checklist:

1. **Add your first MCP server.** Done once any server is registered.
2. **Choose how prompt security starts.** Done when an owner confirms the starting mode; **Start in Monitor** (or **Keep Monitor**) sets Monitor and marks it done.

**Hide this checklist** hides it for every owner. The same checklist appears on the welcome page (`/admin/welcome`) that the first owner sees after setup, along with the sign-in providers in use and the `/mcp` address technicians connect to.

**Security posture (owners).** The posture panel checks what Neti can see of its own configuration against the level named in `Neti:Security:Level` (Open when unset) and the next level up, and links to the page that fixes each item where there is one:

| Level | Checks |
|---|---|
| Open | Durable storage (Postgres); `Neti:Auth:Issuer` is https; `Neti:Secrets:Keys` is set; dev sign-in off; every sign-in provider restricted by tenant, group or email domain |
| Standard | `Neti:Network:Admin:AllowedNetworks` set; approvals in Enforce with a second person for high risk; prompt security in Enforce; no server open to everyone; at least one audit destination |
| Hardened | `Neti:Network:Clients` and `Neti:Network:Browser` allowlists set; token and session lifetimes at or under the Hardened values; client registration off or limited |

Items outside Neti, such as conditional access at your identity provider and your reverse proxy, aren't checked; [security.md](security.md) has the full checklists.

### Live updates

Open admin pages refresh by themselves when something changes on any node: approval requests and policy, prompt security detections and settings, and new audit events (which also carry server health). The Approvals menu item shows how many requests are waiting for you when you hold `approvals.decide`. Nothing needs a manual reload, and with several nodes, a change made on one shows on pages open on the others within seconds.

## Roles and permissions

A role is a name, a description, a set of permissions and its holders. Holders are listed people (chosen from people who have signed in, or entered as `provider:id` for someone who hasn't yet) or anyone whose sign-in carries a matching claim, written one per line as `claim = value`, for example `groups = <Entra group id>`. Claim rules match the claims Neti records at sign-in (the provider's group claims, `groups` and `roles` by default); a change at the identity provider applies from the person's next sign-in.

Manage roles on the **Roles** page. **Add role** and editing a role need `roles.manage`; a role needs a name of up to 60 characters and at least one permission. Until you add a role, only owners can use the admin interface.

### Permissions

| Permission | Category | Allows |
|---|---|---|
| `audit.read` | Audit | Search the audit log and see destination status. |
| `audit.download` | Audit | Download audit events as CSV or JSON Lines. |
| `audit.destinations.manage` | Audit | Add, change, test and delete audit destinations. |
| `security.read` | Prompt security | See totals, modes, rules and scanner health. |
| `security.detections.read` | Prompt security | Open detections and read their excerpts, which can contain client data. |
| `security.detections.triage` | Prompt security | Mark detections reviewed or false positive, or reopen them. |
| `security.settings.manage` | Prompt security | Change modes, rules, custom rules, exceptions and the fail mode. |
| `servers.read` | MCP servers | See servers, their health and their tools. |
| `servers.manage` | MCP servers | Add, change, enable, disable and delete servers. |
| `servers.reconnect` | MCP servers | Reconnect a server on every node. |
| `access.read` | Access | See people, access groups and who can use each server. |
| `access.manage` | Access | Change access groups, server access, tool choices and tool overrides; end people's sign-ins and revoke their access. |
| `signin.manage` | Sign-in | See the identity providers and who may sign in with them. Only owners can change them. |
| `roles.read` | Roles | See roles, who holds them and who the owners are. |
| `roles.manage` | Roles | Create and change roles and who holds them. |
| `approvals.read` | Approvals | See approval requests, decisions, the approval policy and notification channels. |
| `approvals.decide` | Approvals | Approve or deny other people's high-impact tool calls, seeing their arguments, and always allow a tool for one person. |
| `approvals.arguments` | Approvals | See the arguments of held calls without deciding them. |
| `approvals.manage` | Approvals | Change the approval policy, per-tool rules and notification channels, and always allow a tool for everyone. |
| `approvals.confirm.own` | Approvals | Confirm their own high-risk tool calls instead of waiting for a second person, except for tools that always need one. It doesn't open the admin interface. |

Anyone with `roles.manage` can grant themselves any permission, so treat it like ownership; the role editor highlights it with a warning.

### Owners

Owners hold every permission, including the actions reserved for them:

- making someone an owner and removing an owner;
- adding, changing and deleting sign-in providers, since a provider decides who people are.

The Roles page lists owners in its first row for anyone with `roles.read`: those claimed during setup or added in the interface, subjects named in configuration, and claim rules from configuration. An owner can **Add owner** from people who have signed in, and remove owners added in the interface. Owners named in `Neti:Auth:Administrators` can't be removed in the interface, and Neti refuses to remove the last owner. Owner changes are audited as `access.owner.added` and `access.owner.removed`.

If every owner's account is lost, name one in `Neti:Auth:Administrators` and restart; configuration always wins, so nobody can be locked out for good.

### First-time setup

While Neti has no owner, it prints a one-time setup code in its log at start (or uses `Neti:Setup:Code`). The person who opens `/admin/setup`, enters the code and signs in becomes the owner (`access.owner.claimed`), and the code is used up. Owners named in configuration skip this. [getting-started.md](getting-started.md) walks through it.

## Fresh sign-in for high-impact changes

Some changes need a sign-in from the last `Neti:Admin:FreshSignInWindow` (10 minutes by default), so an admin session left open or borrowed can't make them. If the sign-in is older, Neti offers to sign the person in again. It asks the identity provider to prompt for credentials even when they still have a session there, then brings them back to the same page, where they repeat the change. A server, role or approval policy they were filling in is still there when they come back, except API keys and client secrets, which have to be entered again.

| Area | Changes that need a fresh sign-in |
|---|---|
| Roles | Making someone an owner, removing an owner, creating or changing a role, deleting a role |
| Sign-in | Adding or changing a sign-in provider, deleting one |
| People | Ending one or more sign-ins, signing someone out everywhere, revoking all their access |
| MCP servers | Adding a server, deleting a server |
| Approvals | Switching approvals to a weaker mode; saving a policy with a weaker mode or an easier tier for medium or high risk |
| Prompt security | Switching the gateway's mode to a weaker one; setting a server's mode weaker than the one it had |

Other changes, such as editing a server, enabling or disabling it, or changing who can use it, use the normal admin sign-in.

| Setting | Default | What it does |
|---|---|---|
| `Neti:Admin:FreshSignInWindow` | `00:10:00` | How recent a sign-in must be for the changes above |
| `Neti:Auth:Administrators:SessionLifetime` | 8 hours | Longest an admin sign-in lasts |
| `Neti:Admin:Enabled` | `true` | `false` leaves the admin interface out of the deployment |

## Neti's own MCP tools

People whose roles allow it also get read-only tools about Neti itself through `/mcp`, named `neti__<tool>`. They let someone ask their AI client questions such as "who ran the most tools this week" or "what did prompt security flag yesterday" without opening the admin interface.

| Tool | Needs | Returns |
|---|---|---|
| `neti__search_audit` | `audit.read` | Audit events matching an action, person, target, outcome and time range, newest first |
| `neti__audit_summary` | `audit.read` | Event counts over a period, grouped by person, target, action or outcome (by default, tool calls in the last 7 days by person) |
| `neti__destination_status` | `audit.read` | Each audit destination's status, backlog and last error |
| `neti__list_servers` | `servers.read` | Servers, whether they're enabled, how Neti authenticates, health over the last hour, and who may use them (the last only with `access.read`) |
| `neti__list_tools` | `servers.read` | One server's tools as Neti has seen them: offered or not, overrides and retirement |
| `neti__security_status` | `security.read` | Prompt security mode, fail mode, per-server modes, scanner health and the last 24 hours' totals |
| `neti__list_detections` | `security.read` | Detections, newest first; excerpts only with `security.detections.read` |
| `neti__get_detection` | `security.detections.read` | One detection in full, with its excerpt and history |
| `neti__list_people` | `access.read` | People who have signed in, their access groups and last sign-in |
| `neti__list_groups` | `access.read` | Access groups, their members and claim rules, and the servers limited to them |

A person only sees the tools their permissions cover. A call to one they don't hold is answered as an unknown tool and audited as `Denied` with `permission_missing`; other calls are audited like any tool call. Results are labelled as data from Neti's records, to be treated as data rather than instructions, and are not put through prompt security, which would turn every look at a detection into a new detection. No tool changes anything in Neti: changes stay in the admin interface, behind its permissions and fresh sign-in rules.

## Turning the admin interface off

Set `Neti:Admin:Enabled` to `false` to leave the admin pages out of a deployment, for example on nodes that only serve AI clients while administrators use another deployment of the same Neti. The MCP endpoint, OAuth endpoints, account pages and Neti's own MCP tools keep working.
