# Approvals

Approvals let a person stop and look before a high-impact tool call runs: a mass change, a bulk deletion, or a script sent to many machines. Neti assesses every tool call as it passes through the gateway, gives it a risk level with reasons in plain words, and depending on your policy lets it run, asks the person making the call to confirm it, or holds it until someone else approves it. Every request, confirmation, decision and use is recorded in the [audit trail](audit.md). Approvals are managed under **Approvals** in the admin interface.

## How a call is handled

1. A person's AI client calls a tool through Neti.
2. [Prompt security](prompt-security.md) scans the arguments first, so the approval is assessed on the arguments the server will actually receive.
3. Neti assesses the call and works out its risk level: Low, Medium or High.
4. The policy and any tool rule decide who must agree: nobody, the requester, or a second person.
5. If someone must agree, Neti looks for an approval already granted for exactly this call, a standing approval for the tool, or a request already waiting. Otherwise it opens a new request.
6. The call runs once the requester confirms it or an approver approves it. Each approval runs the call once.

Calls that need nothing never touch the approvals database.

## Modes

| Mode | What happens |
|---|---|
| Off | Calls aren't assessed. High-impact calls run without anyone being asked. |
| Monitor (default) | Calls are assessed, and those that would have needed approval are recorded in **History** as Monitored, but nothing is held and nobody is asked. |
| Enforce | Calls that need approval are held until the requester confirms them or a second person approves them. |

Start in Monitor, look at History for a week or two to see what would have been held, tune the bulk thresholds and tool rules, then switch to Enforce. Switching the mode applies on every node within seconds once you confirm it; requests already pending stay until they're decided or expire. Weakening the mode needs a recent sign-in (see [Policy settings](#policy-settings)).

## How risk is assessed

Neti assesses each call itself, offline and deterministically, from what the MCP server says about the tool and from the call's arguments. The same call always gets the same result, and every result comes with its reasons, which are shown to approvers, to the requester and in the audit trail.

### Risk levels

| Level | Shown as | Meaning |
|---|---|---|
| None | Low | Nothing suggests impact. No reasons are recorded. |
| Medium | Medium | Some impact, contained. |
| High | High | Wide or hard-to-undo impact, such as mass changes or scripts across many targets. |

A call's level is the highest level any check below gives it.

### What raises the risk

**A level the server declares.** If the tool's `_meta` carries `io.neti/risk`, `risk`, `impact` or `riskLevel`, a value of `high` or `critical` makes the call High and `medium` or `moderate` makes it Medium. A declared level only raises the risk: `low`, or no value, leaves the rest of the assessment to decide.

**The tool's hints.** MCP tools can mark themselves destructive or read-only. An administrator can override either hint for a tool on the server's access page (see [MCP servers](servers.md)), and the override wins.

- A destructive tool is High risk. Because high-risk calls can only be approved once, a destructive tool can never be covered by a standing approval.
- A read-only hint is ignored, and the call is at least Medium, when something contradicts it: the tool's name says it deletes or removes something, it is also marked destructive, its name says it runs scripts or commands, a script in the arguments changes things, or its name says it works in bulk while the call targets everything or many items.

A [general-purpose tool](#general-purpose-tools) is assessed by the operation it runs instead of its own name and hints.

**The tool's name.** Neti splits the name into words (`delete_users`, `deleteUsers` and `delete-users` all work):

| Name contains | Risk | Unless |
|---|---|---|
| delete, remove, purge, wipe, destroy, drop, erase, reset, disable, terminate, uninstall, revoke, deprovision, offboard | Medium | the tool is marked read-only |
| bulk, mass, batch, all | Medium | the tool is marked read-only |
| shell, webshell, powershell or exec; or run, exec, execute or invoke together with script, command, code, powershell, bash, cmd or sql | Medium | |
| execute, on its own | Medium | the tool is marked read-only |

Only whole words count, so `get_executive_report` isn't taken for a tool that runs scripts.

**How many items the call names.** Neti looks for the largest list in the arguments: an array, a comma, semicolon or line-separated list, or a run of identifiers such as email addresses, GUIDs, IP addresses, host names or IDs mixing letters and digits. The count is compared with the two bulk thresholds in the policy:

| Items named | A call that changes things | Any other call |
|---|---|---|
| at least the high threshold (default 50) | High | Medium |
| at least the medium threshold (default 10) | Medium | Low |

A call "changes things" when the tool isn't read-only and its name says it deletes or works in bulk, it is marked destructive, it runs scripts, or a script in its arguments changes something.

**Whether the call targets everything.** An argument whose value is `*`, `all`, `everyone`, `everything`, `%` or `any`, or a flag set to `true` whose name means everything (for example `allDevices`, `allUsers`, `all_users`, `everyone`), makes a call that changes things High and any other call Medium.

**What a script in the arguments does.** Neti recognises PowerShell, shell commands and SQL in any argument:

| The script | Risk |
|---|---|
| runs a destructive command, such as `Remove-*`, `Disable-*`, `Set-*`, `Reset-*`, `Stop-*`, `Restart-*`, `Uninstall-*`, `Revoke-*`, `Format-Volume`, `rm -r`, `rmdir /s`, `del /f`, `format`, `diskpart`, `shutdown`, `DROP TABLE`, `TRUNCATE`, `DELETE FROM` or `UPDATE ... SET` | Medium |
| runs a destructive command in a loop, or on remote machines (`Invoke-Command`, `Enter-PSSession`, `-ComputerName`, `psexec`, `ssh`) | High |
| pipes a destructive command over everything a query finds (`-Filter *`, `-Identity *`, `-ResultSize Unlimited`) | High |
| changes every row of a table: `UPDATE` or `DELETE` with no `WHERE` | High |
| runs commands on many machines in a loop | Medium |
| runs encoded commands (`-EncodedCommand`, or Base64 decoded and executed) | Medium, or High in a loop or on remote machines |
| is too large to assess (more than 256 KB of script text in one call) | High |

### General-purpose tools

Some tools run many different operations: CIPP's `ExecTool` runs whichever CIPP tool its `name` argument names, and an API tool sends whatever `method` and `endpoint` it's given. The tool's own name and hints say little about such a call, so tell Neti which arguments name the operation. Open the server's access page, choose the tool's edit button and fill in **Arguments that name the operation**, up to three, separated by commas:

| Tool | Arguments |
|---|---|
| CIPP `ExecTool` | `name` |
| An API tool such as `api_invoke` | `method, endpoint` |

A server can declare them itself in the tool's `_meta`, as `io.neti/operationArgument`. What an administrator enters wins. Until one of them says so, Neti assesses the tool like any other.

Neti then assesses the operation:

| The operation | Risk |
|---|---|
| starts by saying it reads, such as `ListMessageTrace`, `get_ticket` or `users.list`, or is an HTTP `GET`, `HEAD` or `OPTIONS` | Low |
| is an HTTP `DELETE`, or its name says it deletes something | Medium, or High when the tool is marked destructive |
| is an HTTP `POST`, `PUT` or `PATCH` | Medium |
| isn't recognised as a lookup, such as `ExecSendPush` | Medium, even when the tool is marked read-only |
| has a name suggesting passwords, keys, tokens or other secrets, such as `ExecGetLocalAdminPassword` | at least Medium, even for a lookup |
| can't be told, because an argument is missing, isn't text, is too long, or appears twice in different letter case | at least Medium; High when the tool is marked destructive |

The number of items, "everything" and scripts in the arguments, and a level the server declares, still raise the risk as for any tool.

The operation is shown after the tool's name, as in `cipp__ExecTool → ListMessageTrace`, in prompts, requests, History, notifications and the audit log. Anything after `?` or `#` in a path or URL is left out, since it can carry secrets; the full arguments are in the request. A [tool rule](#tool-rules) can cover one operation or the whole tool.

### Reasons

Each check adds a reason in plain words, for example `the tool's name says it will delete`, `it names 120 items in "userIds"`, `its script runs "Remove-Mailbox" in a loop` or `the server marks this tool as destructive`. A tool rule that asks the requester adds `an administrator requires approval for this tool`, or for a rule with conditions `an administrator's rule requires approval for calls like this`. One that needs a second person says `requires a second person` instead of `requires approval`. The requester, approvers and notifications all see the same reasons.

## Who agrees

The policy sets a tier for Medium and for High risk. Low-risk calls always run unless a tool rule says otherwise.

| Tier | Shown as | What happens |
|---|---|---|
| None | Nobody | The call runs. |
| Requester | Requester confirms | The person making the call confirms it, with a button in their AI client or on a confirm page. |
| SecondPerson | Second person | Someone else with **Approvals: Approve or deny** approves it in the admin. Nobody can approve their own request. |

People with **Approvals: Confirm own high-risk calls**, which includes every owner, are asked to confirm these calls themselves instead. The prompt says the call is high risk, and the confirmation is audited as `approval.confirmed` with "high risk". A tool rule of "Always need a second person" still applies to them. If they lose the permission before confirming, the call needs a second person again.

By default Medium risk is confirmed by the requester and High risk needs a second person. The admin warns you if you set High to ask less than Medium.

### Tool rules

A tool rule replaces the assessment for a tool on one server, for every call or only for calls that match its conditions. Add them under **Approvals → Rules**. You can pick a tool the server lists, or type the name of one it doesn't list yet (without the server prefix).

| Rule | Effect |
|---|---|
| Follow the assessment | No rule; the risk level and policy decide. Removing a rule returns the tool to this. |
| Never ask | Calls run without asking, even when they look high impact. They are still audited. |
| Always ask the requester | Every call asks the person making it to confirm, even a Low or High risk one. |
| Always need a second person | Every call waits until someone else approves it, whatever the requester's permissions. |

Use "Always need a second person" for tools you never want run on one person's say-so, and "Never ask" sparingly, for tools whose names or arguments mislead the assessment.

**Conditions.** A rule can cover only some of a tool's calls. A call has to match every condition you fill in:

| Condition | Matches |
|---|---|
| Operation | What a [general-purpose tool](#general-purpose-tools) runs, such as `ListMessageTrace` or `POST /users`. |
| People and groups | Calls made by one of the people, or by anyone in one of the groups when they make the call. |
| Arguments | The argument is the value, or one of several. For one inside another argument, put a dot between the names, such as `body.action`. Lists, and arguments whose names look like secrets or contain a dot, can't be compared. |

A rule with conditions beats the rule for the whole tool, so a tool can always need a second person except in one known case. If several match, the strictest applies. If none match, the tool's own rule or the assessment decides.

- **Arguments a rule doesn't check can be anything.** A "Never ask" rule on `action` still applies when the call names a thousand devices instead of one, unless that makes it High risk.
- **High risk.** A "Never ask" rule with conditions leaves out High-risk calls unless you tick **Cover high-risk calls too**. A "Never ask" rule for the whole tool always covers them.
- **Unclear calls.** A "Never ask" rule needs an exact match, including letter case and type, and never applies when Neti can't tell which operation a general-purpose tool runs. A rule that asks also applies to calls that come close: a value in other letter case or in a list, an argument given twice, or an operation Neti can't tell. If only a close match says to ask the requester, the policy can still ask for a second person.
- **Standing approvals** don't cover calls that a rule says always need a second person. They still cover Low and Medium-risk calls when the rule asks the requester; revoke them if it should always ask.

**From a request.** **Create a rule from this request…** on a request, waiting or decided, fills in the server, tool and operation, and offers its person and arguments as conditions. Values Neti hid or redacted aren't offered. Creating a rule doesn't decide the request, and the request then links to the rule.

**Before you save**, **What it covers** shows the calls the rule applies to, the arguments it doesn't or can't check, the tool's other rules, and the requests from the last 30 days it would have covered.

**A "Never ask" rule that covers High-risk calls**, including one for the whole tool, asks you to confirm and needs a [recent sign-in](#policy-settings), like lowering the policy.

**Revoke all access** also takes the person out of every "Never ask" rule that names them, and removes the rule if it named nobody else.

## Policy settings

These are on **Approvals → Policy**. They are stored in the database, apply on every node within seconds of saving, and are audited as `approval.settings.changed`.

| Setting | Default | Range | What it does |
|---|---|---|---|
| Approval mode | Monitor | Off, Monitor, Enforce | See [Modes](#modes). Applies as soon as you confirm it. |
| Medium risk | Requester confirms | Nobody, Requester confirms, Second person | Who agrees to a Medium-risk call. |
| High risk | Second person | Nobody, Requester confirms, Second person | Who agrees to a High-risk call. |
| Medium risk from (items) | 10 | 2 to 10,000 | A call naming at least this many items is at least Medium risk if it changes things. |
| High risk from (items) | 50 | at least the medium threshold, up to 100,000 | At least this many items in a call that changes things is High risk. |
| Hold calls for (seconds) | 180 | 0 to 600 | How long a held call waits for a second person before the AI is told to retry. See [The hold](#the-hold). |
| Decide within (hours) | 24 | 1 to 168 | How long a request waits for a decision before it expires. |
| Use approval within (hours) | 1 | 1 to 24 | How long an approval, once granted, can be used. Keep it short. |

Lowering the mode, or lowering the tier for Medium or High risk, needs a sign-in within the last `Neti:Admin:FreshSignInWindow` (10 minutes by default). If your sign-in is older, Neti offers to sign you in again and bring you back.

Changing the policy needs **Approvals: Manage approvals**. Without it, the Policy tab is read-only.

## The hold

When a call needs a second person, Neti opens the request, notifies approvers and keeps the AI client's call open for the hold time, so an approver who acts quickly lets the call run in the same request.

- While it waits, Neti sends a progress notification every 15 seconds ("Waiting for an approver to approve ...") to clients that asked for progress.
- A client that didn't ask for progress is held for at most 45 seconds, since nothing else stops its own request timeout (often 60 seconds) from firing first.
- If the request is approved during the hold, the call runs at once. If it is denied, withdrawn or revoked, the AI is told so.
- If nobody decides in time, the AI is told the call is waiting and to run exactly the same call again once it's approved.

A hold of 0 answers straight away without waiting.

If the AI client can show forms, Neti first asks the requester, optionally, why they need the call ("Why you need it (optional)", up to 500 characters). Approvers see the answer with the request, marked as written by the requester. Approvers are notified once the requester answers or skips it, and after two minutes at the latest. Clients that can't show forms skip this, and approvers are notified straight away.

## What the AI and the person are told

The AI client always gets a plain answer it can relay, and is told not to retry unchanged when retrying won't help.

| Situation | The AI is told |
|---|---|
| The requester must confirm, and the client can show a form (Claude Code does) | Nothing yet: the person sees a confirm prompt with the reasons and a summary of the arguments, and the call runs when they accept. |
| The requester must confirm, and the client can't show a form | The call needs confirmation, why, and a link to the confirm page; once confirmed, run exactly the same call again. Clients that support URL elicitation open the link themselves. |
| The requester declines or unticks "Run it once" | The call was cancelled and not run. |
| A second person must approve, and nobody decided during the hold | The call needs an approver's OK, why, whether approvers were notified (or a link to send one if no channel delivers), a link to follow the request, when the request expires, and to run exactly the same call again once it's approved. |
| An approver denied it | Who denied it, when, and their note. |
| The same call was denied within the last hour | It was not run, who denied it, when and their note, and not to retry it unchanged. |
| The request was withdrawn, revoked or expired | That it was not run; for an expired request, to run it again to ask again. |
| The arguments are over 64 KB | It was not run because nobody could review it, and to split it into smaller calls. |
| The person already has 20 requests waiting | It was not run, and to withdraw some or wait for decisions. |

The tool-call audit entry (`mcp.tool.call`) records held calls as denied with a reason code such as `approval_pending`, `approval_cancelled`, `approval_withdrawn`, `approval_denied`, `approval_revoked`, `approval_expired` or `approval_refused`. A call that ran on an approval names it in its reason (`approval <id>`). If the server asks the person a question instead of finishing the call, the approval is given back (`approval.returned`) and used again when the call is repeated with the answer. The Audit log page hides the routine holds (`approval_pending`, `approval_cancelled`, `approval_withdrawn`) unless you untick **Hide approval holds**.

Claude Desktop doesn't offer forms yet (through `mcp-remote` it declares no elicitation support), so its users always get the confirm link, and the optional "why you need it" prompt doesn't appear there.

## Confirming your own call

When a call needs the requester's confirmation and the AI client can't show a button, the person opens the link, `<issuer>/account/approvals/<id>`, in their browser.

1. Sign in to Neti if asked. Only the person who made the call can open their request.
2. Read the page: the tool, the reasons, the client it acts on if Neti could tell, when it was requested, when the confirmation expires, and the full arguments.
3. Choose **Confirm and allow this call**, or **Cancel the call**.
4. Confirming needs a sign-in from the last 10 minutes, so an old session or an automated browser can't confirm it. If your sign-in is older, Neti asks you to sign in again and returns you to the page.
5. Go back to the AI and ask it to run the same call again before the time shown. It runs once, with exactly those arguments.

Cancelling records the request as Withdrawn (audited as `approval.cancelled`), and the call doesn't run.

If the policy changed after the request was made so that the call now needs a second person, the confirmation is refused and the person is told to run the call again to ask for an approval.

For a call that needs a second person, the same link shows the request's status instead: waiting, approved, denied (with the approver's reason), revoked, withdrawn or expired. While it waits, the page checks for a decision every 10 seconds, shows whether approvers were notified, offers a review link to send an approver if no channel delivered, and offers **Withdraw the request...**. Withdrawing means nobody is asked any more and the call won't run (audited as `approval.withdrawn`).

## Approving someone else's call

The **Approvals** tab of the Approvals page has four lists, each with the number in it:

- **Needs approver**: requests you can decide. Your own requests appear here but you can't decide them.
- **Needs requester**: requests their requester confirms in their AI client. Shown for information; nobody else decides them.
- **Approved**: approvals waiting to be used. You can revoke one.
- **Standing**: [standing approvals](#standing-approvals), which let a tool run without asking.

Requests that ran, were denied or withdrawn, expired, or were only monitored are in the **History** tab.

Open a request to see who made it, from which AI client, the client tenant it acts on when Neti can tell, the risk and reasons, the requester's own reason if they gave one, and the full arguments. Values under secret-looking keys (password, passphrase, secret, token, API key, private key, credential, connection string) are shown as `[hidden by Neti]`; the approval still covers the original values.

### Decisions

| Choice | Effect | Needs |
|---|---|---|
| **Approve once** | This call, with exactly these arguments, can run once within the use window. High-risk calls ask you to confirm first, showing the risk and what it runs. | Approvals: Approve or deny |
| **Allow \<person\> without asking...** | Approves this call and creates a [standing approval](#standing-approvals) for this tool, or this operation of a general-purpose tool, on this server for this person. | Approvals: Approve or deny |
| **Allow a group without asking...** | Approves this call and creates a standing approval, of the same reach, for everyone in an [access group](access.md) you choose. | Approvals: Manage approvals |
| **Allow everyone without asking...** | Approves this call and creates a standing approval for this tool, or this operation of a general-purpose tool, on this server for everyone. | Approvals: Manage approvals |
| **Deny** | The call won't run. A reason is required; the requester and their AI are shown it. | Approvals: Approve or deny |

The "Allow ... without asking" choices ask for how long (7 days, 30 days or until revoked) and a reason, which is required and recorded with the standing approval. They aren't offered for High-risk calls, for calls that a rule says always need a second person, or when Neti can't tell which operation a general-purpose tool runs: those can only be approved once.

Nobody can decide their own request, whatever their permissions. An attempt is refused and audited with outcome Denied.

After a denial, exactly the same call by the same person is refused straight away for an hour, with the approver's name and reason, rather than opening a new request. After an hour, running it again asks again.

**Undo.** Right after denying, the admin shows **Undo** for 10 seconds; after that Neti refuses to undo the denial. Undoing puts the request back to waiting for a decision (audited as `approval.reopened`). Only the approver who denied it can undo it.

**Several at once.** Select requests under **Needs approver** and choose **Approve** or **Deny**. Approving several approves each once and leaves out High-risk requests, which must be opened and approved one by one. Denying several needs one reason for all of them.

**Revoking.** An approval that hasn't been used can be revoked from its request or from the **Approved** list, with an optional reason. The call can then no longer run; running it again needs a new approval.

### Approve and Deny links in notifications

Email and Teams notifications carry **Approve** and **Deny** links. They never decide anything by themselves: each opens the request's review page in the admin, where Neti signs the approver in, checks their permission again and shows the arguments. Following Approve asks the approver to confirm; following Deny opens the reason field.

## Using an approval

An approval is bound to the person, the server, the tool and the exact arguments (compared after sorting their keys). To use it, the AI runs exactly the same call again within the use window, 1 hour by default. Neti finds the approval, marks it used, and lets the call run once. Any change to the arguments is a different call and asks again. An approval nobody uses in time expires, and shows in History as "Approved, expired unused".

If the call was still held when the approval came in, it runs at once without a retry.

## Standing approvals

A standing approval lets a tool on a server run without asking, for one person, for an access group or for everyone, whatever its arguments and whichever client it's for. They are created only from a request, through **Allow ... without asking**, and they:

- cover Low and Medium-risk calls only; High-risk calls still ask every time;
- don't cover calls that a [tool rule](#tool-rules) says always need a second person;
- last 7 days, 30 days, or until revoked;
- record every call they cover in History (marked "Ran · standing approval", filterable with **Covered by a standing approval**) and in the audit trail as `approval.standing.used`.

For a [general-purpose tool](#general-purpose-tools), a standing approval covers only the operation in the request, whatever the other arguments. One granted before Neti knew the tool's operations covers all of them, including those that read secrets or delete. After you say which arguments name a tool's operation, review its standing approvals and revoke any shown without an operation.

A standing approval for a group covers whoever is in the group when they make the call, by the same membership that decides which servers they can use. Someone who joins later is covered, and someone who leaves is asked again. If the group is deleted, the approval covers nobody. **Revoke all access** doesn't end group approvals; take the person out of the group.

When several exist, one for the person is used first, then one for a group, then one for everyone.

**Listing and revoking.** **Approvals → Standing** lists each one: the tool, who it's for, who granted it, when and why, when it ends, when it was last used and how many calls it has covered. **Revoke** ends it on every node; calls already run stay in History. Revoking one for a person needs **Approvals: Approve or deny**; revoking one for a group or everyone needs **Approvals: Manage approvals**.

The Hardened level in [security.md](security.md) suggests avoiding standing approvals on sensitive servers.

## Reassessment

If the same person runs the same call again while its request is waiting, Neti doesn't open a second request; it points to the one already open. If the new assessment finds a higher risk than before (for example after the tool's hints changed, or a destructive hint was added by an administrator), the waiting request takes the new risk level and reasons, audited as `approval.reassessed`. A request that becomes High risk can then only be approved once.

## Limits

- A held call whose arguments are over 64 KB is refused, since nobody could review it.
- Each person can have at most 20 requests waiting.
- Requests wait up to the decision window (24 hours by default), then expire. Neti expires waiting requests and unused approvals every minute (audited as `approval.expired`).
- Approval requests, decisions and settings are kept in the database; in memory mode they are lost when Neti stops.

## Notifications

When a request needs a second person, Neti notifies approvers on every enabled channel that is told about approvals. Requests the requester confirms send no notifications. A channel can also be told about [blocked detections](#detection-alerts), instead of approvals or as well as them. Add channels under **Approvals → Notifications**; this needs **Approvals: Manage approvals**.

Approval notices say who wants to run which tool, on which client tenant, from which AI client, the risk, the reasons, the requester's reason, when it was requested and expires, the arguments (shortened, with secret-looking values hidden) and links to review, approve or deny. Pick recipients who may see that.

### Channels

| Kind | Shown as | Sends |
|---|---|---|
| Smtp | Email (SMTP) | An email through your SMTP server or relay. |
| Graph | Email (Microsoft 365) | An email from a Microsoft 365 mailbox through Microsoft Graph. |
| Webhook | Webhook | A signed JSON POST to your endpoint. |
| Teams | Microsoft Teams | An Adaptive Card posted to a Teams workflow. |

Channel secrets (SMTP password, Graph client secret, webhook signing secret, the Teams `sig=` key) and the full webhook URL are stored encrypted with `Neti:Secrets:Keys`, which must be set before you can save one, and are never shown again. A stored secret is only kept while the channel points at the same server and account: changing the SMTP host, port, security or username, the Graph tenant or application, or the webhook or Teams address means entering the secret again.

### Detection alerts

Under **Tell this channel about**, tick **Content that prompt security blocked** and choose the lowest severity to alert on (High and above by default). New and existing channels are told only about approvals until you do.

- Neti alerts when a rule whose action is Block refuses content under Enforce. Redacted, logged and "would block" detections send nothing. See [Prompt security](prompt-security.md).
- The same text, matched by the same rule on the same server, sends one alert. Repeats are counted, and each hour they continue, one more notice says how many there were and for whom. After an hour without repeats, the next one alerts as new.
- An alert says who was affected, the tool, the rule, its severity, the AI client and when, with a link that opens the detection. It leaves out the matched text, which can hold client data. Reading that needs **Prompt security: Read detection excerpts**.
- A new alert usually arrives within seconds.

### Set up email through SMTP

1. Choose **Add channel**, give it a name (for example "Service desk leads") and choose **Email (SMTP)**.
2. Enter the SMTP host and port (587 by default), and the security: `starttls` (default), `tls` or `none`.
3. If the server needs a sign-in, enter the username and password. Signing in needs `starttls` or `tls`, so the password isn't sent in the clear. Leave both empty for a relay that doesn't sign in.
4. Enter the From address and 1 to 50 recipient addresses, separated by commas.
5. Save, then choose **Test**.

The SMTP server must be at a public address unless `Neti:Approvals:AllowPrivateSmtpHost` is true, for an internal mail relay. Neti connects to the address it checked, and reports SMTP failures in fixed words rather than the server's own text.

### Set up email through Microsoft 365 (Graph)

1. In Microsoft Entra, register an application (or use an existing one) and create a client secret.
2. Give it the Microsoft Graph **Mail.Send** application permission and grant admin consent.
3. In Exchange Online, scope the application's access to the sender mailbox only.
4. In Neti, add a channel of kind **Email (Microsoft 365)** with the tenant ID or domain (for example `contoso.onmicrosoft.com`), the application (client) ID, the client secret, the sender mailbox and 1 to 50 recipients.
5. Save, then choose **Test**. If Graph refuses, the error says whether the permission, consent or mailbox is the problem.

Sent notices aren't saved to the mailbox's Sent Items.

### Set up a webhook

1. Add a channel of kind **Webhook** and enter the https URL of your receiver. (http is accepted only for this machine, for testing.)
2. Choose **Generate a secret**, and copy it into your receiver now: it is shown once. You can also enter your own of 16 to 256 characters, or choose not to sign, in which case anyone who learns the URL can send fake notices.
3. Save, then choose **Test**.

Each notice is POSTed as JSON:

```json
{
  "type": "approval.requested",
  "id": "<request id>",
  "requestedAt": "...", "expiresAt": "...",
  "person": { "subject": "...", "name": "..." },
  "client": "<client tenant, when known>",
  "app": "<AI client name>",
  "server": "...", "tool": "...", "operation": "...",
  "risk": "High",
  "reasons": ["..."],
  "requesterReason": "...",
  "arguments": { },
  "reviewUrl": "...", "approveUrl": "...", "denyUrl": "..."
}
```

A detection alert is:

```json
{
  "type": "detection.blocked",
  "id": "<detection id>",
  "firstAt": "...", "lastAt": "...", "count": 1,
  "people": ["..."],
  "app": "<AI client name>",
  "server": "...", "tools": ["..."],
  "checked": "ToolResult",
  "rule": "...", "severity": "High",
  "url": "..."
}
```

`checked` is `ToolArguments`, `ToolResult` or `ToolDescription`. A count of repeats has the type `detection.repeated`, with the latest detection's `id`.

A test notice has `"type": "approval.test"` or `"detection.test"`. Every request carries `X-Neti-Timestamp`, and a signed one also carries `X-Neti-Signature: sha256=<hex>`. To verify it:

1. Compute the HMAC-SHA256 of the `X-Neti-Timestamp` value, a `.`, and the raw request body, keyed with the signing secret.
2. Compare it with the hex after `sha256=` in constant time.
3. Reject timestamps more than 5 minutes old.
4. Ignore a notice whose `id` you have already handled, since a failed delivery is retried.

Redirects are not followed. Only the URL's scheme and host are shown back, since its path and query often hold a key.

### Set up Microsoft Teams

1. In Teams, open the channel's **Workflows** and create one from the template "Post to a channel when a webhook request is received" (trigger: "When a Teams webhook request is received").
2. Copy the URL it shows, including its `sig=` parameter.
3. In Neti, add a channel of kind **Microsoft Teams** and paste the full URL. Neti stores the `sig=` key encrypted and shows only the address.
4. Save, then choose **Test**.

Each request posts an Adaptive Card with the summary, the facts and **Approve** and **Deny** buttons. A detection alert posts one with **Open in Neti**.

### Testing a channel

**Test** sends a clearly labelled notice ("[Test]", "no call is waiting") through the channel now, without Approve or Deny links. A channel told about both approvals and detections gets one of each. The result is shown at once and recorded on the channel as its last delivery or last error, and the test is audited as `approval.channel.tested` (outcome Failure if it failed).

### Delivery, retries and failing channels

- Each enabled channel is notified separately and retried on its own, so one failing channel doesn't hold up the others. Approvers are notified once per request.
- A notice is only sent while the request is still waiting; a request decided in the meantime isn't announced.
- Each attempt waits up to 10 seconds for an answer. A failed attempt is retried after 5 and 30 seconds, then after 2, 10 and 30 minutes, then given up.
- Failures that retrying can't fix are not retried: a refused sign-in, a 4xx answer (other than 408 and 429), or settings that need editing.
- When a receiver answers 429 or 503 with `Retry-After`, Neti waits as long as it asked, up to 60 seconds, before the next quick retry.
- Errors never quote the receiver's response.
- Every attempt is audited as `approval.notification.sent`, or `promptsecurity.notification.sent` for a detection alert, with outcome Success or Failure and the attempt number.

The Notifications tab shows each channel's last delivery and last error. A channel with a last error counts as failing until it delivers again; saving a change to its delivery settings clears it. The Approvals page warns when some channels are failing, when Enforce is on and no channel is delivering, or when a channel told only about detections is failing. When no channel is delivering, the AI and the requester's status page offer the review link so the requester can send it to an approver themselves.

**Send notifications (untick to pause)** stops a channel without deleting it. Deleting a channel deletes its stored secret; requests and decisions are kept.

### Private notification targets

By default notification traffic only reaches public addresses, so a channel can't be pointed at internal services.

| Setting | Default | What it does |
|---|---|---|
| `Neti:Approvals:AllowPrivateNotificationTargets` | false | When true, webhook, Graph and Teams traffic may reach private and loopback addresses. |
| `Neti:Approvals:AllowPrivateSmtpHost` | false | When true, the SMTP server may be at a private address, for an internal mail relay. |

Both are read at startup. [security.md](security.md) recommends leaving the first off, and turning on the second only for an internal relay.

## Permissions

| Permission | Shown as | Allows |
|---|---|---|
| `approvals.read` | Approvals: See approvals | See requests, decisions, the policy and notification channels, without call arguments. |
| `approvals.arguments` | Approvals: See call arguments | See the arguments of held calls without deciding them. |
| `approvals.decide` | Approvals: Approve or deny | Approve, deny and revoke other people's requests (seeing their arguments), allow a tool for one person, and revoke standing approvals for one person. |
| `approvals.manage` | Approvals: Manage approvals | Change the policy, tool rules and notification channels, allow a tool for a group or everyone, and revoke those standing approvals. |
| `approvals.confirm.own` | Approvals: Confirm own high-risk calls | Confirm their own calls that would otherwise wait for a second person. It doesn't open the admin interface. |

See [Access](access.md) for roles. Ending a person's approvals when they leave is part of **Revoke all access**; see [Offboarding](security.md#offboarding-and-lost-devices).

## Audit events

| Action | Recorded when |
|---|---|
| `approval.monitored` | In Monitor mode, a call would have needed approval. |
| `approval.requested` | A request was opened. The reason names the request, the tier and the risk reasons. |
| `approval.reason.given` | The requester said why they need the call. |
| `approval.confirmed` | The requester confirmed their own call. |
| `approval.cancelled` | The requester cancelled their own call. |
| `approval.approved` | An approver approved a request; the reason notes "always" and its duration for standing approvals. |
| `approval.denied` | An approver denied a request, with their reason. |
| `approval.reopened` | An approver undid their denial. |
| `approval.revoked` | An approver revoked an unused approval. |
| `approval.withdrawn` | The requester withdrew a request waiting for an approver. |
| `approval.used` | An approval was used and the call ran. |
| `approval.expired` | Requests or approvals expired; the reason lists them. |
| `approval.reassessed` | A waiting request took a higher risk level. |
| `approval.standing.granted` | A standing approval was created. |
| `approval.standing.used` | A standing approval covered a call. |
| `approval.standing.revoked` | A standing approval was revoked. |
| `approval.person_revoked` | A person's requests, approvals and standing approvals were ended by Revoke all access. |
| `approval.settings.changed` | The policy changed; the reason shows before and after. |
| `approval.rule.changed` | A tool rule was set or removed, with its conditions and the request it came from. |
| `approval.channel.created`, `approval.channel.changed`, `approval.channel.deleted` | A notification channel was added, changed or removed. Secret and URL changes are noted, never their values. |
| `approval.channel.tested` | A test notice was sent. |
| `approval.notification.sent` | An approval notice was delivered, or an attempt failed. |
| `promptsecurity.notification.sent` | A detection alert was delivered, or an attempt failed. |

Admin changes that make no difference aren't recorded; refused ones are recorded with outcome Failure and the reason. See [Audit trail](audit.md) for searching and exporting.
