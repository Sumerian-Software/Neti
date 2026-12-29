# Access

Access decides who can use each MCP server and which of its tools Neti offers. A new server is open to nobody until an administrator chooses; after that, people see and can call a server's tools only if they are in its audience and the tool is offered. This page covers server audiences, access groups, tool policy and per-tool changes, and the people pages where you see what someone holds and end their access.

Seeing access needs `access.read`; changing it needs `access.manage` (see [admin.md](admin.md#permissions)). Admin roles, which decide what someone can do in Neti's admin interface, are separate from access and covered in [admin.md](admin.md#roles-and-permissions).

## Who can use a server

Each server has an audience, set on its **Access and tools** page (open a server on the **MCP servers** page, or choose its **Access and tools** button):

| Audience | Who can use the server |
|---|---|
| **Nobody** | No one. Every new server starts here. |
| **Only these groups** | Members of at least one of the chosen access groups |
| **Everyone who can sign in** | Anyone your sign-in providers let in |

People outside the audience don't see the server's tools at all. If they call one anyway, the AI is told it's an unknown tool, and the call is audited as `Denied` with `server_not_allowed`.

To open a new server to a group:

1. Create the group on the **Access** page if it doesn't exist yet (see [Access groups](#access-groups)).
2. On **MCP servers**, open the server.
3. Under **Who can use it**, choose **Only these groups** and pick the groups.
4. Review the tool policy (below) and save.

The page warns before you save a change that takes the server away from people, and names who loses it. Changes reach every node and every connected client within seconds; connected clients are told their tool list changed (see [servers.md](servers.md#tool-list-changes)).

Changes are audited as `access.server.groups`. The posture panel on the dashboard flags servers open to everyone at the Standard level and above ([admin.md](admin.md#dashboard)).

## Access groups

Groups are managed on the **Groups** tab of the **Access** page. A group has a name (up to 60 characters), an optional description, and members:

- **Listed people**: chosen from people who have signed in or been [imported](#importing-people-before-they-sign-in), or entered one per line as `provider:id` for anyone else.
- **Claim rules**: one per line as `claim = value`. Anyone whose sign-in carries a matching claim is a member, for example `groups = <Entra group object id>`, or `tid = <tenant id>` for everyone in one tenant.

A group's editor also lists the servers limited to it. Picking a server there adds the group to that server's audience (switching a server open to everyone or nobody to this group); clearing one takes the group off it.

### Groups from your identity provider

Neti records each person and their claims at every sign-in: the provider's group claims (`groups` and `roles` unless the provider's `GroupClaims` setting says otherwise), plus a few it needs itself such as the email claim. Claim rules match these recorded claims, so:

- a change at the identity provider, such as adding someone to an Entra group, applies from that person's next sign-in;
- a change in Neti, such as a new claim rule, applies within seconds;
- a rule on a claim Neti doesn't record never matches. A person's page lists the claims they arrived with.

**Entra group names.** Entra sends group object IDs, not names. When the app registration of an Entra sign-in provider has the Microsoft Graph application permission `GroupMember.Read.All` with admin consent, Neti looks names up with the provider's client secret:

- the group, role and sign-in provider editors offer **Add an Entra group by name** and list the chosen groups by name;
- names replace IDs across the admin interface, first-time setup and Neti's own MCP tools; hover over a name to see the ID;
- a chosen ID that isn't a group in your tenant is flagged (directory roles aren't looked up), and two groups with the same name show their IDs when you search.

Rules still store and match the ID, because that is what Entra sends and names can change or repeat. A renamed group keeps working, and its new name shows within the hour. The audit trail stores IDs as well, so exports show them.

Without the permission, IDs are shown on their own and sign-in is unaffected. [sign-in.md](sign-in.md) covers setting up the provider.

### Deleting a group

Deleting a group removes it from every server. Neti refuses to delete a group that is the only group of a server, since that would change who can use the server by accident: give the server another group, or choose another audience, first.

Group changes are audited as `access.group.created`, `access.group.changed` and `access.group.deleted`.

## Tool policy

The **Tool policy** on a server's **Access and tools** page decides which of its tools are offered to its audience:

| Policy | Effect |
|---|---|
| **Offer every tool unless switched off** | Every tool is offered unless you switch it off. A tool the server adds later appears straight away. |
| **Offer only tools switched on; new tools wait for review** | Only tools you switch on are offered. A tool the server adds later stays hidden until someone with `access.manage` switches it on. |

Use the second for sensitive servers, so a tool a server gains in an update can't reach technicians before someone has looked at it. When you switch an existing server to it, you can keep the tools offered now switched on; any of those that prompt security has flagged still wait for review.

Neti records a server's tools as clients list them. Until a client has listed them, for a per-user server until someone connected has, the page says Neti hasn't seen them yet.

### Per-tool switches

Each tool has an **Offered** switch. A switch you set keeps your choice whatever the policy; **follow the policy** clears it. The list can be searched, filtered (waiting for review, offered, not offered, changed, flagged by prompt security) and sorted, and **Apply to the shown** switches every tool in the current filter on or off, or lets them follow the policy. Nothing changes until you save; the page lists what will change and warns when tools stop being offered to people.

A call to a tool that isn't offered is answered as an unknown tool and audited as `Denied` with `tool_not_offered`. Tool choices are audited as `access.server.tools`.

### What clients see of a tool

Choose a tool's edit button to change how it's presented, or to retire it:

- **Title**: replaces the title the server publishes.
- **Description**: replaces the server's description, and with it anything the server hid in it. Use this when prompt security flags a description, or when a description misleads the model.
- **Read-only hint** and **Destructive hint**: override the server's hints. Clients use them to decide when to ask before running a tool, and Neti's approvals use them to assess risk ([approvals.md](approvals.md)).
- **Arguments that name the operation**: for a general-purpose tool that runs many operations, so approvals assess the operation and not the tool. For example `name`, or `method, endpoint`. Clients don't see this. See [General-purpose tools](approvals.md#general-purpose-tools).
- **Retire this tool**, with a **Note for callers**, for example "Use the ticketing server instead." A retired tool is hidden from everyone. A call to it doesn't reach the server: the AI is told the tool has been retired and was not run, followed by your note, and the call is audited as `Denied` with `tool_retired`.

Tool changes are audited as `access.tool.override`.

## People

The **People** tab of the **Access** page lists everyone who has signed in to Neti or been imported, with their groups, admin roles and last sign-in. Open someone to see their page.

### Importing people before they sign in

With `access.manage`, **Import people** on the **People** tab adds the members of Microsoft Entra groups before their first sign-in, so you can put them in access groups and roles ahead of time. Only Entra is supported.

It needs an Entra sign-in provider with a client secret, whose app registration has the Microsoft Graph application permissions `GroupMember.Read.All` and `User.Read.All` with admin consent. A provider set up in configuration also needs `SubjectClaim` set to `oid`. If one is missing, the preview names it; see [Microsoft Graph permissions](sign-in.md#microsoft-graph-permissions).

1. Pick the Entra groups to import from. Only direct members are read, so add nested groups themselves. Accounts disabled in Entra are left out.
2. **Preview** shows who would be added, updated or removed. Nothing is saved yet.
3. **Import** saves the people and remembers the groups. **Sync now** on the **People** tab reads the same groups again; nothing syncs by itself.

To stop syncing a group, open **Import people** again, remove it, then preview and choose **Save and sync**. Removing every group turns the button into **Stop importing**. The preview lists who will be removed.

Importing gives nobody access by itself, and the provider's sign-in rules still apply. Imported people show as **Not signed in yet**. Until they sign in, claim rules are matched against the imported groups only, as a preview; at sign-in the claims the provider sends replace them. If the two differ, for example because the app registration doesn't send a group, the sign-in wins.

A sync never changes people who have signed in. Someone who never signed in and is no longer in the groups is removed, unless an access group, role or owner entry names them. Owners can only be picked from people who have signed in.

Imports are audited as `access.people.imported`.

A person's page shows:

- **What they hold now**: their AI client sign-ins grouped by client and, within a client, by device, each with the app and system it came from and the address it last refreshed from; their connected accounts at per-user servers; and their approvals.
- **About them**: their id, sign-in provider, first and last sign-in, groups, the servers they can use, their admin roles and permissions, and the claims their identity provider sent at sign-in.
- A link to their audit trail, for people with `audit.read`.

A hosted connector refreshes from its vendor's servers, so its sign-ins show as coming through those servers rather than from the person's device. Neti keeps device details only as long as the sign-in lasts.

### Ending sessions and revoking access

With `access.manage`, the person's page offers:

| Action | What it does | Use it when |
|---|---|---|
| **End this sign-in** / **End all** (per client) | Signs out one sign-in, or every sign-in in one client | One device is lost and you can tell which sign-in is its |
| **Sign out everywhere** | Revokes every AI client token they hold; their admin and account pages stop working within a minute | A device is lost or stolen and you can't tell which sign-in is its |
| **Revoke all access** | Signs them out everywhere, disconnects every account they connected at backend servers (revoking each at its server where supported), ends their open approval requests and unused approvals, and revokes standing approvals granted to them alone | Someone leaves, or an account may be compromised |

Each asks for confirmation and a [fresh sign-in](admin.md#fresh-sign-in-for-high-impact-changes), and is audited (`auth.session.revoked`, `auth.sessions.revoked`, `access.person_revoked`). **Revoke all access** runs every part even if another fails, shows the result of each, names any server where an account couldn't be revoked so you can remove it in that service, and offers to try the failed parts again. If you act on yourself, your admin session ends too.

None of these stop the person signing in again. Disable them at your identity provider as well.

## Offboarding

For a technician who leaves, or a lost or stolen device, follow [Offboarding and lost devices](security.md#offboarding-and-lost-devices) in the security guide. In short: open the person under **Access → People**, choose **Revoke all access** (or **Sign out everywhere** for a lost device), follow up on any server it lists, and disable the person at your identity provider.
