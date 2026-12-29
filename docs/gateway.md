# The gateway

The gateway is Neti's MCP endpoint, `/mcp`. AI clients connect to it once and see the tools of every MCP server the signed-in person may use, named `<server>__<tool>`. Every request is authenticated and rate limited, and every tool call passes through access rules, prompt security and approvals before Neti forwards it to the server, then is audited. This page walks through what happens on each call, what the AI is told when something stops it, and the settings that shape it.

## What happens on each call

For a `tools/call` request, Neti works through these steps in order. A step that refuses the call ends it there.

1. **Network allowlist.** With `Neti:Network:Clients:AllowedNetworks` set, requests from other addresses get a 403 (see [security.md](security.md#network-allowlists)).
2. **Authentication.** The request needs a Neti access token with the `mcp` scope.
3. **Rate limit.** Each person has a budget of requests a minute.
4. **Routing.** Neti splits the tool name at the first `__` to find the server. Names starting `neti__` are [Neti's own tools](admin.md#netis-own-mcp-tools).
5. **Access.** The person must be in the server's audience, and the tool must be offered and not retired ([access.md](access.md)).
6. **Connection.** For a server that acts as the user, the person must have connected their account ([servers.md](servers.md#how-per-user-oauth-works)).
7. **Prompt security on the arguments.** The arguments are scanned; a rule can redact them or block the call ([prompt-security.md](prompt-security.md)).
8. **Approvals.** A high-impact call can wait for the requester's confirmation or a second person ([approvals.md](approvals.md)).
9. **Forwarding.** Neti sends the call to the server, with the person's own token for a per-user server, and waits up to the tool call timeout.
10. **Prompt security on the result.** Each text block and any structured content of the answer is scanned; a rule can redact or withhold it.
11. **Audit.** The call is recorded with who, which tool, the outcome and how long it took.

`tools/list` follows the same rules: a person sees only servers they may use and tools that are offered, with any title, description or hints an administrator set, a `<server>__connect` tool for each per-user server they haven't connected, and Neti's own tools their permissions cover. Tool descriptions are scanned too, and a tool whose description is blocked is left out of the list.

## Authentication

Neti is the OAuth 2.1 authorization server for `/mcp` and issues its own tokens; [sign-in.md](sign-in.md) covers how people sign in and how clients register. On `/mcp`:

| Request | Answer | Audited as |
|---|---|---|
| No token | 401, with `WWW-Authenticate` pointing at Neti's protected resource metadata, so the client can start sign-in | not audited |
| Expired, unknown or wrong-audience token | 401 with `error="invalid_token"` | `auth.token.rejected` (`expired`, `unknown_token`, `wrong_audience`), at most once a minute per client address and reason |
| Valid token without the `mcp` scope | 403 with `error="insufficient_scope"` | `auth.forbidden` |

Neti never passes its own tokens to backend servers.

## Rate limits

Each person may make `Neti:Gateway:RequestsPerMinute` requests a minute to `/mcp`, in bursts up to the same number; the budget refills in steps every 10 seconds. `0` turns the limit off. The limit counts every request on the endpoint, not just tool calls, and is kept per node.

A refused request gets a 429 with `Retry-After`. The first refusal for a person in any minute is audited as `mcp.rate_limited` (outcome `Denied`); further refusals in that minute aren't recorded.

Requests to `/mcp` are always counted per person, because they are authenticated first. `Neti:RateLimits:SharedNetworks` doesn't change this limit: it raises the per-address limits of the OAuth endpoints for networks many people share, such as an office's way out to the internet or an AI vendor's servers (see [security.md](security.md)).

## Size limits

A request to `/mcp` may be up to `Neti:Gateway:MaxRequestBytes` (1 MB); a larger one gets a 413. Neti reads up to `Neti:Gateway:MaxResultBytes` (2 MB) of a server's answer. When an answer is larger, Neti stops reading and tells the AI that the tool ran but its answer was too large. Text and files sent as base64 count at their encoded size. Raising either limit needs more memory on each node.

Each node handles requests over 256 KB within a shared budget of four full-size requests, and one person can use half of it. The rest wait their turn; when too many are waiting, a request gets a 503 with `Retry-After`. Smaller requests never wait.

## Access check

Neti decides each call from its own copy of the access rules, refreshed on every node within seconds of a change and at least every minute. If the rules can't be fetched at all, calls fail rather than open a restricted server.

| Refusal | Answer to the AI | Audit reason |
|---|---|---|
| Unknown tool, or a disabled or deleted server | Unknown tool | `unknown_tool` |
| Person not in the server's audience | Unknown tool | `server_not_allowed` |
| Tool not offered | Unknown tool | `tool_not_offered` |
| Tool retired | The tool has been retired and was not run, with the administrator's note | `tool_retired` |
| Neti tool without its permission | Unknown tool | `permission_missing` |

These are audited with outcome `Denied`. Answering "unknown tool" means a person can't learn what a server they can't use offers by probing it.

## Prompt security

The arguments of every call that has any are scanned before forwarding, and the result is scanned before the AI sees it. Depending on the rule and the mode:

- **Redact** replaces the matched text with `[redacted by Neti: <rule>]` before the server or the AI sees it;
- **Block** refuses the call, or withholds the result, and tells the AI why;
- in **Monitor**, matches are recorded and nothing changes.

Every match is recorded as a detection and an audit event (`promptsecurity.detection`). [prompt-security.md](prompt-security.md) covers modes, rules, the fail mode and triage.

## Approvals

After the arguments are scanned, Neti assesses the call's risk. Depending on the approval policy the call runs, waits for the requester to confirm it in their AI client or in a browser, or waits a few minutes for a second person to approve it. A call that ran on an approval names that approval in its audit entry. [approvals.md](approvals.md) covers the policy, what the AI is told while a call waits, and the guard rails.

## Forwarding and timeouts

Neti keeps sessions with backend servers on each node: one shared session for servers with no credentials, an API key or a client id and secret, and one per person for servers that act as the user ([servers.md](servers.md#authentication-modes)).

A call with no answer within `Neti:Gateway:ToolCallTimeout` (5 minutes) is abandoned. The AI is told the server didn't answer in time and that **the outcome is unknown**: the tool may have finished, partly run or still be running, so it should check the effect before repeating a tool that changes anything. It is told the same when the connection is lost after the call was sent. Neti says a tool **was not run** only when the call can't have reached it.

When a connection to a server fails, the next call opens a new one. Other calls still running on the old connection are left to finish.

A client's `notifications/cancelled` cancels the call on the server too. The call is audited as `cancelled`.

### Progress

A client that sends `_meta.progressToken` with `tools/call` receives the server's progress notifications under its own token. The server is given a token of Neti's own for each call, so people sharing a backend session never see each other's progress. Calls held for approval also report progress while they wait.

## Errors returned to the AI

When Neti can't run a call, it answers with a tool error the model can act on, rather than a protocol error:

| Situation | What the AI is told | Audit |
|---|---|---|
| Server unreachable, or it refused the request | The server is unavailable and the tool was not run; retry the call | `Failure`, `server_unavailable` |
| Connection lost after the call was sent | The connection was lost; the outcome is unknown; check before calling again | `Failure`, `server_disconnected` |
| Answer over the size limit | The tool ran, but its answer is too large; ask for less | `Failure`, `result_too_large` |
| No answer within the timeout | The server didn't answer within the timeout; the outcome is unknown; check before calling again | `Failure`, `server_timeout` |
| Server rejected the arguments or request | The server rejected the call, with the server's message | `Failure`, `server_rejected` |
| Per-user server not connected | The tools act as the person and their account isn't connected, with a link to connect | `Denied`, `connection_required` |
| Per-user connection expired or revoked | The connection has expired or was revoked, with a link to reconnect | `Denied`, `connection_required` |
| The server's sign-in service unreachable | The sign-in service is unavailable and the tool was not run; retry | `Failure`, `server_unavailable` |
| Prompt security blocked the arguments | Why, from the rule that matched; the tool was not run | `Denied`, `prompt_security_blocked`, plus a detection |
| Prompt security blocked the result | Why, from the rule that matched; the tool ran, but its result was withheld | `Denied`, `prompt_security_result_blocked`, plus a detection |
| Unknown tool, or a disabled or deleted server | Unknown tool | `Denied`, `unknown_tool` |
| Tool returned an error itself | The tool's own error, passed through | `Failure`, `tool_error` |

`Denied` means Neti stopped the call; `Failure` means the server or the tool failed. For the connect link, clients that support URL elicitation get it as an elicitation instead of in the text, once a minute at most for each person, server and client; the call is audited the same way. `server_unavailable`, `server_timeout` and `server_disconnected` are what marks a server as failing on the MCP servers page; `server_rejected`, `result_too_large` and tool errors don't ([servers.md](servers.md#server-health)).

## Sessions

Clients that open a session with `initialize` (protocol 2025-11-25 and earlier, which includes Claude Desktop) keep a session with the gateway. Neti uses it to tell them when their tool list changes. Clients on the stateless 2026-07-28 revision, which includes Claude Code, are served without a session and open a `subscriptions/listen` stream to be told instead.

With Redis configured, a session can continue on another node behind the load balancer, but only for the person who opened it: another person presenting the same session id can't take it over. Running more than one node needs Redis ([operations.md](operations.md)).

Per-user backend sessions close after `Neti:Gateway:UserSessionIdleTimeout` (10 minutes) unused, and reopen on the next call.

### Tool list changes

Neti sends `notifications/tools/list_changed` to the sessions and streams it holds when:

- an administrator adds, changes, enables, disables or deletes a server (everyone);
- access groups, who can use a server, tool choices or tool overrides change (everyone);
- a person connects or disconnects a per-user server (that person only).

A `subscriptions/listen` stream carries only tool list changes; Neti has no prompts or resources to announce. While a stream is quiet, Neti sends a keep-alive every `Neti:Gateway:StreamKeepAliveInterval` (30 seconds), so set the idle timeout of any proxy in front higher than that. At the same time it checks that the sign-in behind the stream still counts, and ends the stream within two intervals of the person being signed out. Streams also end when Neti stops; clients open a new one.

A backend server's own `list_changed` notification makes Neti list that server's tools again on the next request; Neti otherwise reuses a server's tool list for `Neti:Gateway:ToolListCacheDuration` (30 seconds). Some clients ignore `list_changed`; see [servers.md](servers.md#clients-that-need-a-restart).

## Title, instructions and the lean endpoint

`Neti:Gateway:Title` (up to 80 characters) and `Neti:Gateway:Instructions` (up to 1500) are sent to every client at `initialize`. Models read the instructions, so use them for guidance such as which server to use for what, and put no secrets or client data in them.

`/mcp/lean` serves the same tools as four: `search_tools`, `describe_tool`, `call_tool` (read-only tools only) and `call_write_tool`. It suits clients that load every tool definition up front. Calls run the real tool through the same steps above and are audited under the real tool's name. Client-side approval rules keyed on tool names see only the four, so point only clients that need it at this endpoint. Lean sessions and streams aren't sent `list_changed`; each search sees the current tools.

## What is audited per call

Every tool call writes one `mcp.tool.call` event with:

| Field | Contents |
|---|---|
| Actor | The person's subject and name |
| Client | The OAuth client id of the AI client |
| Target | The tool, as `<server>__<tool>` (the real tool for lean calls) |
| Outcome | `Success`, `Failure` or `Denied` |
| Reason | Why it was refused or failed, and the approval it used, if any |
| Duration | How long Neti spent on the call |
| Client address | The address of the request, after trusted proxy headers; for hosted connectors, the vendor's servers |

Calls held for approval are recorded as `Denied` with `approval_pending`, `approval_cancelled` or `approval_withdrawn`, also when the client is sent a link to confirm as a URL elicitation. A client on the stateless 2026-07-28 revision repeats the call with the person's answer, so a confirmed call has two entries: `approval_pending`, then the call itself. A server can also ask the person a question before it finishes a call, such as its own confirmation prompt. Neti passes the question on, names the server in it, and records the call as `Denied` with `input_requested`; the call with the answer is recorded separately. This works for questions with a form, on AI clients that can show one. Other clients' calls reach the server marked as unable to ask, so it can fall back to something else. The dashboard leaves these holds out of its refused-call count. Other approval outcomes (`approval_denied`, `approval_revoked`, `approval_expired`, `approval_refused`, `approval_unusable`) are recorded the same way. Prompt security detections and approval decisions have their own events. [audit.md](audit.md) covers searching, downloading and exporting them.

## Settings

| Setting | Default | What it does |
|---|---|---|
| `Neti:Gateway:RequestsPerMinute` | `600` | Requests a minute each person may make to `/mcp`; `0` turns the limit off |
| `Neti:Gateway:ToolCallTimeout` | `00:05:00` | How long Neti waits for a server's answer before telling the AI the outcome is unknown |
| `Neti:Gateway:MaxRequestBytes` | `1048576` | Largest request to `/mcp`, from 65536 to 30000000 |
| `Neti:Gateway:MaxResultBytes` | `2097152` | Largest answer Neti reads from a server, from 65536 to 100000000 |
| `Neti:Gateway:UserSessionIdleTimeout` | `00:10:00` | When an unused per-user backend session is closed |
| `Neti:Gateway:StreamKeepAliveInterval` | `00:00:30` | How often a quiet `subscriptions/listen` stream gets a keep-alive and its sign-in is checked |
| `Neti:Gateway:ToolListCacheDuration` | `00:00:30` | How long a server's tool list is reused |
| `Neti:Gateway:BackendRefreshInterval` | `00:01:00` | How often each node reloads the server list even without a change notice |
| `Neti:Gateway:Title` | none | Title clients show for the gateway, up to 80 characters |
| `Neti:Gateway:Instructions` | none | Guidance every client receives, up to 1500 characters |
| `Neti:Network:Clients:AllowedNetworks` | everyone | Address ranges allowed to call `/mcp` and the OAuth endpoints |

Neti refuses to start if a duration isn't positive, `RequestsPerMinute` is negative, a size limit is out of range, or the title or instructions are too long.
