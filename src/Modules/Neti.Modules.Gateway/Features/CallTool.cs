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
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>tools/call: routes <c>&lt;server&gt;__&lt;tool&gt;</c> to the server, as the calling user where the server acts as them.</summary>
internal static partial class CallTool {
    public static async ValueTask<CallToolResult> HandleAsync(
        BackendSessions sessions, IUserConnections connections, IPromptScanner scanner, ClaimsPrincipal? user, string? clientName,
        CallToolRequestParams request, bool urlElicitation, CancellationToken cancellationToken) {
        var servers = await sessions.CurrentAsync(cancellationToken).ConfigureAwait(false);
        var separator = request.Name.IndexOf(McpServerNames.ToolSeparator, StringComparison.Ordinal);
        if (separator <= 0 || !servers.TryGetValue(request.Name[..separator], out var server)) {
            return ConnectTools.Error($"Unknown tool \"{request.Name}\".");
        }
        var forwarded = new CallToolRequestParams {
            Name = request.Name[(separator + McpServerNames.ToolSeparator.Length)..],
            Arguments = request.Arguments,
            Meta = request.Meta,
        };
        var info = server.Info;

        Backend backend;
        string? subject = null;
        if (server.Shared is { } shared) {
            backend = shared;
        } else {
            subject = user?.FindFirst(NetiClaims.Subject)?.Value;
            if (subject is null) {
                return ConnectTools.Error($"Tools of \"{info.Name}\" act as the signed-in user, and this session has none.");
            }
            UpstreamAccess access;
            try {
                access = await connections.GetAccessAsync(subject, info, null, cancellationToken).ConfigureAwait(false);
            } catch (Exception ex) when (ex is not OperationCanceledException) {
                LogCallFailed(sessions.Logger, ex, info.Name, forwarded.Name);
                return ConnectTools.Error($"The sign-in service of \"{info.Name}\" is unavailable: tool \"{request.Name}\" was not run. Retry the call.");
            }
            if (access.State != ConnectionState.Connected) {
                return ConnectTools.ConnectionRequired(connections, info, access.State, forwarded.Name, urlElicitation);
            }
            backend = sessions.UserBackend(info, subject);
            if (forwarded.Name == ConnectTools.ConnectTool && !await HasToolAsync(backend, ConnectTools.ConnectTool, cancellationToken).ConfigureAwait(false)) {
                return ConnectTools.Text($"Your {ConnectTools.Display(info)} account is already connected. Its tools are listed as {info.Name}{McpServerNames.ToolSeparator}<tool>.");
            }
        }

        var caller = ContentScanning.Caller.From(user, clientName);
        var (arguments, refused) = await ContentScanning.ScanArgumentsAsync(scanner, info, forwarded.Name, forwarded.Arguments, caller, cancellationToken)
            .ConfigureAwait(false);
        if (refused is not null) {
            return refused;
        }
        forwarded.Arguments = arguments;

        CallToolResult result;
        try {
            result = await backend.CallToolAsync(forwarded, cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException and not McpException) {
            if (subject is not null) {
                var access = await ConnectTools.AccessOrNullAsync(connections, subject, info, cancellationToken).ConfigureAwait(false);
                if (access is { State: not ConnectionState.Connected }) {
                    return ConnectTools.ConnectionRequired(connections, info, access.State, forwarded.Name, urlElicitation);
                }
            }
            LogCallFailed(sessions.Logger, ex, info.Name, forwarded.Name);
            return ConnectTools.Error($"Backend \"{info.Name}\" is unavailable: tool \"{request.Name}\" was not run. Retry the call.");
        }
        return await ContentScanning.ScanResultAsync(scanner, info, forwarded.Name, result, caller, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<bool> HasToolAsync(Backend backend, string name, CancellationToken cancellationToken) {
        try {
            return (await backend.ListToolsAsync(cancellationToken).ConfigureAwait(false)).Any(t => t.Name == name);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            return true;
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} failed calling {Tool}")]
    private static partial void LogCallFailed(ILogger logger, Exception ex, string backend, string tool);
}

/// <summary>Audits every tool call: who, which tool, outcome and duration.</summary>
internal static class ToolCallAudit {
    public const string Action = "mcp.tool.call";

    public static McpRequestHandler<CallToolRequestParams, CallToolResult> Filter(
        McpRequestHandler<CallToolRequestParams, CallToolResult> next) =>
        async (context, cancellationToken) => {
            var services = context.Services ?? context.Server.Services
                ?? throw new InvalidOperationException("MCP request has no service provider.");
            var audit = services.GetRequiredService<IAuditWriter>();
            var started = Stopwatch.GetTimestamp();
            var outcome = AuditOutcome.Failure;
            string? reason = null;
            try {
                var result = await next(context, cancellationToken).ConfigureAwait(false);
                outcome = result.IsError == true ? AuditOutcome.Failure : AuditOutcome.Success;
                reason = result.IsError == true ? "tool_error" : null;
                return result;
            } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                reason = "cancelled";
                throw;
            } catch (Exception ex) {
                reason = ex.GetType().Name;
                throw;
            } finally {
                await audit.WriteAsync(new AuditEvent {
                    Action = Action,
                    Outcome = outcome,
                    Actor = context.User?.FindFirst(NetiClaims.Subject)?.Value,
                    ActorName = context.User?.FindFirst(NetiClaims.Name)?.Value,
                    ClientId = context.User?.FindFirst(NetiClaims.ClientId)?.Value,
                    Target = context.Params?.Name,
                    Duration = Stopwatch.GetElapsedTime(started),
                    Reason = reason,
                }, CancellationToken.None).ConfigureAwait(false);
            }
        };
}
