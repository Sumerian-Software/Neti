using System.Diagnostics;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>tools/call: routes <c>&lt;server&gt;__&lt;tool&gt;</c> to the server, as the calling user where the server acts as them.</summary>
internal static partial class CallTool {
    public static async ValueTask<CallToolResult> HandleAsync(
        BackendSessions sessions, ConnectionsClient connections, ScannerClient scanner, AccessRules policy, ClaimsPrincipal? user,
        string? clientName, CallToolRequestParams request, bool urlElicitation, McpServer client, ApprovalsClient approvals, ApprovalWaiters waiters,
        CancellationToken cancellationToken) {
        var servers = await sessions.CurrentAsync(cancellationToken).ConfigureAwait(false);
        var separator = request.Name.IndexOf(McpServerNames.ToolSeparator, StringComparison.Ordinal);
        if (separator <= 0 || !servers.TryGetValue(request.Name[..separator], out var server)) {
            ToolCallAudit.Deny(ToolCallAudit.UnknownTool);
            return ConnectTools.Error($"Unknown tool \"{request.Name}\".");
        }
        var forwarded = new CallToolRequestParams {
            Name = request.Name[(separator + McpServerNames.ToolSeparator.Length)..],
            Arguments = request.Arguments,
            Meta = request.Meta,
            InputResponses = InputRelay.Answers(request),
            RequestState = request.RequestState,
        };
        var info = server.Info;
        if (!await policy.CanUseServerAsync(user?.FindFirst(NetiClaims.Subject)?.Value, info.Id, cancellationToken).ConfigureAwait(false)) {
            ToolCallAudit.Deny("server_not_allowed");
            return ConnectTools.Error($"Unknown tool \"{request.Name}\".");
        }
        var connectByNeti = server.Shared is null && forwarded.Name == ConnectTools.ConnectTool;
        if (!connectByNeti && await RefusedByPolicyAsync(policy, info, forwarded.Name, request.Name, cancellationToken).ConfigureAwait(false) is { } refusedByPolicy) {
            return refusedByPolicy;
        }

        Backend backend;
        string? subject = null;
        if (server.Shared is { } shared) {
            backend = shared;
        } else {
            subject = user?.FindFirst(NetiClaims.Subject)?.Value;
            if (subject is null) {
                ToolCallAudit.Deny("user_required");
                return ConnectTools.Error($"Tools of \"{info.Name}\" act as the signed-in user, and this session has none.");
            }
            UpstreamAccess access;
            try {
                access = await connections.GetAccessAsync(subject, info, null, cancellationToken).ConfigureAwait(false);
            } catch (Exception ex) when (ex is not OperationCanceledException) {
                LogCallFailed(sessions.Logger, ex, info.Name, forwarded.Name);
                ToolCallAudit.Failed(ToolCallAudit.Unavailable);
                return ConnectTools.Error($"The sign-in service of \"{info.Name}\" is unavailable: tool \"{request.Name}\" was not run. Retry the call.");
            }
            if (access.State != ConnectionState.Connected) {
                return await ConnectTools.ConnectionRequiredAsync(connections, sessions.ConnectPrompts, info, access.State, forwarded.Name, subject,
                    user?.FindFirst(NetiClaims.ClientId)?.Value, urlElicitation, cancellationToken).ConfigureAwait(false);
            }
            backend = sessions.UserBackend(info, subject);
            if (connectByNeti) {
                if (!await HasToolAsync(backend, ConnectTools.ConnectTool, cancellationToken).ConfigureAwait(false)) {
                    return ConnectTools.Text($"Your {ConnectTools.Display(info)} account is already connected. Its tools are listed as {info.Name}{McpServerNames.ToolSeparator}<tool>.");
                }
                if (await RefusedByPolicyAsync(policy, info, forwarded.Name, request.Name, cancellationToken).ConfigureAwait(false) is { } refusedConnect) {
                    return refusedConnect;
                }
            }
        }

        var caller = ContentScanning.Caller.From(user, clientName);
        var (arguments, refused) = await ContentScanning.ScanArgumentsAsync(scanner, info, forwarded.Name, forwarded.Arguments, caller, cancellationToken)
            .ConfigureAwait(false);
        if (refused is not null) {
            return refused;
        }
        forwarded.Arguments = arguments;

        if (await ApprovalGate.CheckAsync(approvals, waiters, policy, info, backend, forwarded, request, user, clientName, client, cancellationToken).ConfigureAwait(false) is { } held) {
            return held;
        }

        Func<ProgressNotificationValue, ValueTask>? onProgress = request.ProgressToken is { } clientToken
            ? async value => await client.NotifyProgressAsync(clientToken, value, null, cancellationToken).ConfigureAwait(false)
            : null;
        var canAsk = ApprovalGate.CanAskForm(client);
        var timeout = sessions.Options.ToolCallTimeout;
        CallToolResult result;
        try {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(timeout);
            try {
                result = await backend.CallToolAsync(forwarded, canAsk, onProgress, deadline.Token).ConfigureAwait(false);
            } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested) {
                LogCallTimedOut(sessions.Logger, info.Name, forwarded.Name, timeout);
                ToolCallAudit.Failed(ToolCallAudit.TimedOut);
                return ConnectTools.Error($"Backend \"{info.Name}\" did not answer \"{request.Name}\" within {Describe(timeout)}. "
                    + "The outcome is unknown: the tool may have finished, partly run or still be running. "
                    + "If it changes anything, check its effect before calling it again.");
            }
        } catch (McpProtocolException ex) when (ex.ErrorCode is McpErrorCode.InvalidParams or McpErrorCode.InvalidRequest) {
            ToolCallAudit.Failed(ToolCallAudit.Rejected);
            return ConnectTools.Error($"Backend \"{info.Name}\" rejected \"{request.Name}\": {ex.Message}");
        } catch (AnswerTooLargeException) {
            ToolCallAudit.Failed(ToolCallAudit.TooLarge);
            return ConnectTools.Error($"\"{request.Name}\" ran, but its answer is over {sessions.Options.MaxResultBytes / 1024} KB, more than Neti passes on. "
                + "Ask for less, for example with a filter, a limit or paging. If the tool changes anything, don't repeat it.");
        } catch (CallNotRunException ex) {
            if (subject is not null) {
                var access = await ConnectTools.AccessOrNullAsync(connections, subject, info, cancellationToken).ConfigureAwait(false);
                if (access is { State: not ConnectionState.Connected }) {
                    return await ConnectTools.ConnectionRequiredAsync(connections, sessions.ConnectPrompts, info, access.State, forwarded.Name, subject,
                        user?.FindFirst(NetiClaims.ClientId)?.Value, urlElicitation, cancellationToken).ConfigureAwait(false);
                }
            }
            LogCallFailed(sessions.Logger, ex, info.Name, forwarded.Name);
            ToolCallAudit.Failed(ToolCallAudit.Unavailable);
            return ConnectTools.Error($"Backend \"{info.Name}\" is unavailable: tool \"{request.Name}\" was not run. Retry the call.");
        } catch (Exception ex) when (ex is not McpException && !cancellationToken.IsCancellationRequested) {
            LogCallFailed(sessions.Logger, ex, info.Name, forwarded.Name);
            ToolCallAudit.Failed(ToolCallAudit.Disconnected);
            return ConnectTools.Error($"The connection to \"{info.Name}\" was lost before \"{request.Name}\" answered. "
                + "The outcome is unknown: the tool may have finished, partly run or still be running. "
                + "If it changes anything, check its effect before calling it again.");
        }
        if (InputRelay.Asked(result) is { } asked) {
            if (ToolCallAudit.ApprovalUsed is { } approval) {
                await approvals.ReturnAsync(approval, CancellationToken.None).ConfigureAwait(false);
            }
            if (await ContentScanning.ScanQuestionAsync(scanner, info, forwarded.Name, asked, caller, cancellationToken).ConfigureAwait(false) is { } withheld) {
                return withheld;
            }
            if (!canAsk || InputRelay.Question(ConnectTools.Display(info), asked) is not { } question) {
                ToolCallAudit.Failed(ToolCallAudit.Rejected);
                return ConnectTools.Error($"\"{request.Name}\" was not finished: \"{info.Name}\" asked for input that this AI client can't give through Neti.");
            }
            ToolCallAudit.Deny(ToolCallAudit.InputRequested);
            throw question;
        }
        return await ContentScanning.ScanResultAsync(scanner, info, forwarded.Name, result, caller, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<CallToolResult?> RefusedByPolicyAsync(
        AccessRules policy, McpServerInfo info, string tool, string requested, CancellationToken cancellationToken) {
        if (await policy.OverrideAsync(info.Id, tool, cancellationToken).ConfigureAwait(false) is { Retired: true } retired) {
            ToolCallAudit.Deny("tool_retired");
            return ConnectTools.Error($"Tool \"{requested}\" has been retired and was not run."
                + (retired.RetiredHint is { } hint ? $" {hint}" : " Ask an administrator what replaces it."));
        }
        if (!await policy.IsOfferedAsync(info.Id, tool, cancellationToken).ConfigureAwait(false)) {
            ToolCallAudit.Deny("tool_not_offered");
            return ConnectTools.Error($"Unknown tool \"{requested}\".");
        }
        return null;
    }

    private static async Task<bool> HasToolAsync(Backend backend, string name, CancellationToken cancellationToken) {
        try {
            return (await backend.ListToolsAsync(cancellationToken).ConfigureAwait(false)).Any(t => t.Name == name);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            return true;
        }
    }

    private static string Describe(TimeSpan timeout) =>
        timeout.TotalMinutes >= 1 && timeout.Seconds == 0 ? $"{timeout.TotalMinutes:0} minute{(timeout.TotalMinutes == 1 ? "" : "s")}" : $"{timeout.TotalSeconds:0} seconds";

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} did not answer {Tool} within {Timeout}")]
    private static partial void LogCallTimedOut(ILogger logger, string backend, string tool, TimeSpan timeout);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} failed calling {Tool}")]
    private static partial void LogCallFailed(ILogger logger, Exception ex, string backend, string tool);
}

/// <summary>Audits every tool call: who, which tool, outcome and duration.</summary>
internal static class ToolCallAudit {
    public const string Action = "mcp.tool.call";

    private const int MaxTarget = 512;

    private static readonly AsyncLocal<Note?> Current = new();

    /// <summary>Records that the gateway refused the call it is handling, so it is audited as denied with this reason.</summary>
    public static void Deny(string reason) {
        if (Current.Value is { } note) {
            note.Reason = reason;
        }
    }

    /// <summary>Reasons that mean the server, not the tool, failed; server health is read from them.</summary>
    public const string Unavailable = "server_unavailable";

    public const string TimedOut = "server_timeout";

    /// <summary>The connection failed after the call was sent, so the tool may have run.</summary>
    public const string Disconnected = "server_disconnected";

    /// <summary>The tool ran, but its answer was larger than Neti passes on.</summary>
    public const string TooLarge = "result_too_large";

    public const string Rejected = "server_rejected";

    /// <summary>The server asked the person a question first; the AI client repeats the call with the answer.</summary>
    public const string InputRequested = "input_requested";

    public const string UnknownTool = "unknown_tool";

    public const string PromptSecurityBlocked = "prompt_security_blocked";

    /// <summary>The tool ran, but prompt security withheld its result.</summary>
    public const string PromptSecurityResultBlocked = "prompt_security_result_blocked";

    /// <summary>Records why a failed call failed, when the server rather than the tool was at fault.</summary>
    public static void Failed(string reason) {
        if (Current.Value is { } note) {
            note.Failure = reason;
        }
    }

    /// <summary>Records the approval that let the call run, so the audit entry names it.</summary>
    public static void Approved(Guid approval) {
        if (Current.Value is { } note) {
            note.Approval = $"approval {approval}";
            note.ApprovalId = approval;
        }
    }

    /// <summary>The approval the call being handled runs on, if any.</summary>
    public static Guid? ApprovalUsed => Current.Value?.ApprovalId;

    /// <summary>Audits the call under the real tool it ran, for calls made through the lean endpoint.</summary>
    public static void Target(string tool) {
        if (Current.Value is { } note) {
            note.Target = tool;
        }
    }

    private sealed class Note {
        public string? Reason { get; set; }

        public string? Target { get; set; }

        public string? Failure { get; set; }

        public string? Approval { get; set; }

        public Guid? ApprovalId { get; set; }
    }

    public static McpRequestHandler<CallToolRequestParams, CallToolResult> Filter(
        McpRequestHandler<CallToolRequestParams, CallToolResult> next) =>
        async (context, cancellationToken) => {
            var services = context.Services ?? context.Server.Services
                ?? throw new InvalidOperationException("MCP request has no service provider.");
            var audit = services.GetRequiredService<IAuditWriter>();
            var started = Stopwatch.GetTimestamp();
            var outcome = AuditOutcome.Failure;
            string? reason = null;
            var denial = new Note();
            Current.Value = denial;
            try {
                var result = await next(context, cancellationToken).ConfigureAwait(false);
                outcome = denial.Reason is not null ? AuditOutcome.Denied : result.IsError == true ? AuditOutcome.Failure : AuditOutcome.Success;
                reason = denial.Reason ?? (result.IsError == true
                    ? $"{denial.Failure ?? "tool_error"}{(denial.Approval is null ? "" : $" ({denial.Approval})")}"
                    : denial.Approval);
                return result;
            } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                reason = "cancelled";
                throw;
            } catch (Exception ex) when (ex is UrlElicitationRequiredException or InputRequiredException && denial.Reason is not null) {
                outcome = AuditOutcome.Denied;
                reason = denial.Reason;
                throw;
            } catch (Exception ex) {
                reason = $"{ex.GetType().Name}{(denial.Approval is null ? "" : $" ({denial.Approval})")}";
                throw;
            } finally {
                await audit.WriteAsync(new AuditEvent {
                    Action = Action,
                    Outcome = outcome,
                    Actor = context.User?.FindFirst(NetiClaims.Subject)?.Value,
                    ActorName = context.User?.FindFirst(NetiClaims.Name)?.Value,
                    ClientId = context.User?.FindFirst(NetiClaims.ClientId)?.Value,
                    Target = (denial.Target ?? context.Params?.Name) is { Length: > MaxTarget } name ? name[..MaxTarget] : denial.Target ?? context.Params?.Name,
                    Duration = Stopwatch.GetElapsedTime(started),
                    Reason = reason,
                }, CancellationToken.None).ConfigureAwait(false);
            }
        };
}
