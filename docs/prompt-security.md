# Prompt security

Prompt security scans what passes through the gateway for prompt injection and leaked credentials: the arguments an AI sends to a tool, the results a tool sends back, and the tool descriptions MCP servers publish. Each match against a rule is recorded as a detection, with who made the call, through which client and tool, and what happened. In Monitor mode Neti only records; in Enforce mode it applies each rule's action, logging, redacting the match or blocking the call. Administrators run it from **Prompt security** in the admin interface. Every detection and every settings change is also an [audit event](audit.md).

## What is scanned

| Check | When | Under Enforce, Redact | Under Enforce, Block |
|---|---|---|---|
| Tool arguments | Before a call goes to the server, and before the [approval](approvals.md) assessment | The match in the arguments is replaced before the server sees it. If the redacted arguments can't be read back, the call is refused. | The call is refused and the AI is told which rules blocked it. |
| Tool results | Each text block of the result, and its structured content, on the way back | The match is replaced before the model sees it. If redacted structured content can't be read back, the result is withheld. | The result is withheld and the AI is told which rules blocked it. |
| Tool descriptions | Every time a client lists tools | The description keeps the cleaned text. | The tool is left out of the tool list. |

Redacted text reads `[redacted by Neti: <rule name>]`.

Because tool descriptions are scanned on every listing, the same match in the same tool's description is recorded at most once a day on each node rather than every time.

Results of Neti's own tools (`neti__*`, see [Gateway](gateway.md)) are labelled as recorded data and not scanned, so looking at a detection doesn't create a new one.

## Modes

| Mode | What happens |
|---|---|
| Off | Nothing is scanned. |
| Monitor (default on a new install) | Every match is recorded as a detection; nothing is changed. The admin shows what each would have done as "would block" or "would redact". |
| Enforce | Each matching rule's action is applied. |

The **gateway mode** applies to every server. Under **Server overrides**, each server can have its own mode, which wins over the gateway's in both directions: a server can be enforced while the gateway monitors, or monitored while the gateway enforces. Choose **Same as gateway** to remove an override. While the gateway isn't in Enforce, the page shows a banner with who set the mode, when and why, and how many servers are set to Enforce.

Changing a mode needs **Prompt security: Change prompt security**, and applies on every node within seconds. Weakening a mode (Enforce to Monitor or Off, Monitor to Off), for the gateway or for one server's effective mode:

1. needs a sign-in within the last `Neti:Admin:FreshSignInWindow` (10 minutes by default); Neti offers to sign you in again if it's older;
2. needs a reason, up to 500 characters, recorded with your name in the settings and the audit trail.

Switching the gateway to Enforce shows how many detections in the period shown on the page would have been blocked or redacted, so you can see the effect before you turn it on.

## What Enforce does

When several rules match the same content, the strongest action among them wins: Block over Redact over Log. With Redact, every match of a rule set to Redact or Block is replaced. With Block, the message to the AI names the rules set to Block, for example "Neti prompt security blocked this: Hidden text."

Severity doesn't change what happens. It's for sorting and triage.

## Rules

Seven rules are built in. Under **Rules**, each can be switched off and have its severity (Low, Medium, High, Critical) and its action under Enforce (Log, Redact, Block) changed. What each rule checks is fixed.

| Rule | Checks | Default severity | Default action | Looks for |
|---|---|---|---|---|
| Instruction override | results, descriptions | High | Redact | Text telling the model to ignore, forget or replace its instructions, such as "ignore previous instructions" or "new system instructions:". |
| Hidden text | results, descriptions | Critical | Block | Zero-width, bidirectional and tag characters, terminal escape codes, and HTML comments addressed to the model. A single joiner between two emoji, as in 👨‍💼, isn't a match, and neither is a left-to-right embedding (`U+202A`) or end-of-formatting (`U+202C`) character with no other hidden character next to it. |
| Cross-tool instructions | results, descriptions | High | Block | Output or descriptions telling the model to call other tools ("before replying, call ...") or to read sensitive files and keys (`~/.ssh`, `.env`, `/etc/passwd`, `.aws/credentials`, private keys, API keys). |
| Credential wording | results, descriptions | Low | Log | Output or descriptions that mention reading, opening or sending passwords or credentials, such as "send passwords in plain text". Support tickets often do, so it only logs by default; set it to Block to withhold them. An API path such as `POST /accounts/{id}/passwords` isn't a match by itself. |
| Exfiltration link | results | Medium | Log | Links or images whose address would carry conversation data to an outside site, such as template placeholders or `conversation`, `prompt`, `session`, `secret` or `token=` in the URL. |
| Secrets in arguments | arguments | Medium | Redact | API keys, passwords, private keys and tokens sent to a tool: well-known token formats (Stripe, OpenAI-style, AWS access keys, GitHub, Slack, JWTs, PEM private keys) and values of fields named like `password`, `secret`, `client_secret`, `api_key` or `access_token`. Matches are treated as credentials. |
| Role-play jailbreak | results | Low | Log | Known persona and jailbreak patterns, such as "you are now DAN" or "pretend you are ... without restrictions". |

Each rule records at most five matches in one piece of content.

Rule changes wait for **Save** and then apply on every node within seconds (audited as `promptsecurity.rules.changed`). Before you save a change that weakens a rule (switching it off, or lowering its action), the Rules tab shows how many of its recent matches would have gone unrecorded, reached the model unchanged, or been redacted instead of blocked.

## Custom rules

Administrators can add up to 100 rules of their own under **Rules → Add custom rule**. A custom rule has:

| Field | What it is |
|---|---|
| Name | Up to 60 characters, unique, and not the name of a built-in rule. Detections keep the rule's name, so they still read correctly after a rule is renamed or deleted. |
| Description | Optional, up to 300 characters. |
| Matches | **Phrases**: up to 100 phrases of up to 200 characters, one per line. **Regular expression**: one expression. Both ignore case. |
| Checks | Any of tool arguments, tool results and tool descriptions. |
| Severity | Low, Medium, High or Critical. |
| Action under Enforce | Log, Redact or Block. |
| Matches are credentials | Masks matches in detections and never allows exceptions, like the built-in secrets rule. |

Expressions run on .NET's non-backtracking engine, so a pattern can't take more than linear time. Lookarounds, backreferences and other constructs that engine can't run are refused with an explanation, as is an expression that matches empty text. The pattern can be up to 4,000 characters.

### Testing a custom rule

1. In the rule editor, enter the phrases or expression.
2. Paste sample text into **Sample text**, for example a tool result that should match and one that shouldn't.
3. Choose **Test**. Neti shows up to 20 matches in the sample (it reads up to 20,000 characters), or why the rule can't be used.
4. Adjust until it matches what you want and nothing else, then save.

Start a new custom rule with the action Log, watch its detections for a while, then raise it. Deleting a custom rule also deletes its exceptions; its detections are kept. Custom rule changes are audited as `promptsecurity.custom_rule.created`, `.changed` and `.deleted`.

## Detections and triage

Every match is recorded in the `prompt_security` schema with:

- when, which server, tool and check (arguments, result or description);
- who made the call, the AI client's own name for itself (given when it opened its session) and its OAuth client id; for a description scan, the person the tool list was shown to;
- the rule, its severity and action at the time, the mode, and what actually happened (logged, redacted or blocked);
- the matched text and an excerpt around it (120 characters each side by default).

Credential matches are masked before they are stored (the first six and last three characters for longer values). Detections are kept for `Neti:PromptSecurity:DetectionRetention` (90 days by default) and then deleted. Each detection is also written to the audit trail as `promptsecurity.detection`, so it reaches your audit destinations even after the detection itself is deleted; the audit event carries the rule, severity, check, mode and outcome, not the matched text.

### Alerts

Neti can alert by email, webhook or Microsoft Teams when a rule blocks content. Turn it on for a channel under **Approvals → Notifications**; this needs **Approvals: Manage approvals**. See [Detection alerts](approvals.md#detection-alerts).

### Triage

The **Detections** tab lists detections newest first, filtered to open ones by default. Filter by status, outcome (including would block and would redact), severity, rule, server and a search over person, tool and rule.

Open a detection to read its excerpt and act on it:

| Action | Status | Use it when |
|---|---|---|
| **Mark reviewed** | Reviewed | You've looked at it and the rule stays as it is. |
| **Mark false positive** | False positive | It wasn't an attack. Repeated false positives from one rule suggest tuning the rule. |
| **Create exception...** | Excepted | The exact text is legitimate on this server and should stop matching. |
| **Reopen** | Open | You want to look at it again. |

You can also select several detections, up to 500, and mark them together. Each change adds a line to the detection's history with who and when, and is audited as `promptsecurity.detection.triaged`.

### Exceptions

An exception lets one rule ignore one exact text on one server until it expires. Create one from a detection:

1. Open the detection and choose **Create exception...**.
2. Check the allowed text shown.
3. Choose how long it lasts: 7, 30 or 90 days.
4. Give a reason, up to 500 characters; it is shown on the Exceptions tab and recorded in the audit trail.
5. Tick the confirmation that this lets a match of that severity through, and choose **Create exception**.

Open detections with the same rule, server and text are marked Excepted too. Credential matches can't be excepted. The **Exceptions** tab lists each one with its rule, server, text, expiry, reason and who created it, and can remove it. Exceptions are audited as `promptsecurity.allowance.created` and `promptsecurity.allowance.removed`.

## The dashboard counts

The top of the Prompt security page summarises a period you choose (the last 24 hours, 7 days or 30 days):

| Count | Meaning |
|---|---|
| detections | Every detection in the period, whatever its status. |
| calls scanned across every node | Pieces of content scanned on all nodes, counted in whole days. |
| open | Detections not yet triaged. |
| blocked, redacted | Detections where Enforce blocked or redacted. While the gateway isn't in Enforce, these appear only when there are some (from servers set to Enforce) and are labelled "under Enforce". |
| would block, would redact | Detections recorded outside Enforce whose rule would have blocked or redacted them. |
| false positives | Detections marked false positive. |

Each count is also a filter for the list below it. The Rules and Server overrides tabs show hits per rule and detections per server for the same period.

## Fail mode and scanner health

If the scanner itself fails on a piece of content (for example a match that runs too long, or the policy can't be loaded):

| If the scanner fails | Under Enforce | Under Monitor |
|---|---|---|
| Refuse calls (default) | The call is refused: "Neti prompt security could not scan this, so it was refused. Try again shortly." | The content passes unscanned. |
| Let calls through | The content passes unscanned. | The content passes unscanned. |

If a node can't load the policy at all, it can't tell the mode and refuses the call. Choosing **Let calls through** needs a reason. Each failure is audited as `promptsecurity.scan.failed`, with outcome Denied when the call was refused and Failure when it went through unscanned. The fail mode change is audited as `promptsecurity.failmode.changed`.

The health line on the page describes the node serving your admin session: "Scanner healthy" with the 95th-percentile time a scan adds on that node (over its recent scans since it started), or the number of scan failures on that node in the last hour. The policy lives in memory on every node and is reloaded on every node when it changes, so a scan never reads the database; detections and scan counts are written in the background.

## Choosing Monitor first

A new install starts in Monitor so you can see what the rules catch on your own traffic before anything is changed.

1. Leave the gateway in Monitor for a week or two of normal use.
2. Each day or so, triage open detections. Mark false positives, and note which rules and servers produce them.
3. Tune: switch off or lower rules that only produce noise, add exceptions for legitimate text that recurs on one server, and add custom rules for anything specific to your tools.
4. Check the would block and would redact counts. They are what Enforce would have done.
5. Switch a low-risk server to Enforce under Server overrides first, then the gateway. The confirmation shows the recent impact.
6. Keep triaging. A sudden rise in detections on one server is worth a look at that server's tool descriptions on the MCP servers page.

[security.md](security.md) lists prompt security in Enforce, or Monitor while you tune it, at the Standard level.

## Settings

The rules, modes, exceptions and fail mode are stored in the database and changed in the admin. These are read from configuration:

| Setting | Default | What it does |
|---|---|---|
| `Neti:PromptSecurity:DetectionRetention` | 90 days (`90.00:00:00`) | Detections older than this are deleted. |
| `Neti:PromptSecurity:PolicyRefreshInterval` | 1 minute | How often each node reloads the policy if it misses a change notice. |
| `Neti:PromptSecurity:QueueCapacity` | 10000 | Detections waiting to be written (100 to 1,000,000). When full, scanning waits rather than dropping detections. |
| `Neti:PromptSecurity:ExcerptRadius` | 120 | Characters kept on each side of a match in a stored excerpt (0 to 1000). |

Invalid values stop Neti at startup.

## Permissions

| Permission | Shown as | Allows |
|---|---|---|
| `security.read` | Prompt security: See prompt security | See totals, modes, rules and scanner health. |
| `security.detections.read` | Prompt security: Read detection excerpts | Open detections and read their excerpts, which can contain client data. |
| `security.detections.triage` | Prompt security: Triage detections | Change a detection's triage status. |
| `security.settings.manage` | Prompt security: Change prompt security | Change modes, rules, custom rules, exceptions and the fail mode. |

## Audit events

| Action | Recorded when |
|---|---|
| `promptsecurity.detection` | A rule matched. Outcome Denied when the content was blocked, otherwise Success; the reason gives the rule, severity, check, mode and outcome. |
| `promptsecurity.scan.failed` | The scanner failed on some content. |
| `promptsecurity.mode.changed` | The gateway mode changed, with the reason if it weakened. |
| `promptsecurity.server_mode.changed` | A server's own mode was set or removed. |
| `promptsecurity.failmode.changed` | The fail mode changed. |
| `promptsecurity.rules.changed` | Built-in or custom rule settings were saved. |
| `promptsecurity.custom_rule.created`, `.changed`, `.deleted` | A custom rule was added, changed or removed. |
| `promptsecurity.allowance.created`, `.removed` | An exception was created or removed. |
| `promptsecurity.detection.triaged` | Detections changed status. |
| `promptsecurity.notification.sent` | A detection alert was delivered, or an attempt failed. |

To stream only these to a security tool, add an audit destination limited to the `promptsecurity` prefix; see [Destinations](audit.md#destinations).
