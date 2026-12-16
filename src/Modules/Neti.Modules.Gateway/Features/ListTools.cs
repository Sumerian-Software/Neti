using System.Security.Claims;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>tools/list: every enabled server's tools as <c>&lt;server&gt;__&lt;tool&gt;</c>, as the calling user sees them.</summary>
internal static partial class ListTools {
    public static async ValueTask<ListToolsResult> HandleAsync(
        BackendSessions sessions, IUserConnections connections, IPromptScanner scanner, ClaimsPrincipal? user, string? clientName,
        CancellationToken cancellationToken) {
        var servers = await sessions.CurrentAsync(cancellationToken).ConfigureAwait(false);
        var caller = ContentScanning.Caller.From(user, clientName);
        var lists = await Task.WhenAll(servers.Values.Select(async s => await ContentScanning.ScanToolsAsync(
            scanner, s.Info, await ListOneAsync(sessions, connections, s, caller.Subject, cancellationToken).ConfigureAwait(false), caller,
            cancellationToken).ConfigureAwait(false))).ConfigureAwait(false);
        return new ListToolsResult { Tools = [.. lists.SelectMany(l => l)] };
    }

    private static async Task<IEnumerable<Tool>> ListOneAsync(
        BackendSessions sessions, IUserConnections connections, BackendSessions.ServerEntry server, string? subject, CancellationToken cancellationToken) {
        var info = server.Info;
        try {
            if (server.Shared is { } shared) {
                return (await shared.ListToolsAsync(cancellationToken).ConfigureAwait(false)).Select(t => Prefixed(info.Name, t));
            }
            if (subject is null) {
                return [];
            }
            var access = await connections.GetAccessAsync(subject, info, null, cancellationToken).ConfigureAwait(false);
            if (access.State != ConnectionState.Connected) {
                return [ConnectTools.ConnectToolFor(info, access.State)];
            }
            var tools = await sessions.UserBackend(info, subject).ListToolsAsync(cancellationToken).ConfigureAwait(false);
            return tools.Select(t => Prefixed(info.Name, t));
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            if (subject is not null && server.Shared is null
                && await ConnectTools.AccessOrNullAsync(connections, subject, info, cancellationToken).ConfigureAwait(false) is { State: not ConnectionState.Connected } access) {
                return [ConnectTools.ConnectToolFor(info, access.State)];
            }
            LogListFailed(sessions.Logger, ex, info.Name);
            return [];
        }
    }

    private static Tool Prefixed(string backend, Tool tool) => new() {
        Name = backend + McpServerNames.ToolSeparator + tool.Name,
        Title = tool.Title,
        Description = tool.Description,
        InputSchema = tool.InputSchema,
        OutputSchema = tool.OutputSchema,
        Annotations = tool.Annotations,
        Icons = tool.Icons,
        Meta = tool.Meta,
    };

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} could not list its tools; leaving them out")]
    private static partial void LogListFailed(ILogger logger, Exception ex, string backend);
}
