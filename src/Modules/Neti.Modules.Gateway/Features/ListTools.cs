using System.Security.Claims;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using Neti.Modules.Access.Contracts;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>tools/list: every enabled server's tools as <c>&lt;server&gt;__&lt;tool&gt;</c>, as the calling user sees them.</summary>
internal static partial class ListTools {
    public static async ValueTask<ListToolsResult> HandleAsync(
        BackendSessions sessions, ConnectionsClient connections, ScannerClient scanner, AccessRules policy, ClaimsPrincipal? user,
        string? clientName, CancellationToken cancellationToken) {
        var servers = await sessions.CurrentAsync(cancellationToken).ConfigureAwait(false);
        var caller = ContentScanning.Caller.From(user, clientName);
        var usable = new List<BackendSessions.ServerEntry>();
        foreach (var server in servers.Values) {
            if (await policy.CanUseServerAsync(caller.Subject, server.Info.Id, cancellationToken).ConfigureAwait(false)) {
                usable.Add(server);
            }
        }
        var lists = await Task.WhenAll(usable.Select(async s => await ContentScanning.ScanToolsAsync(
            scanner, s.Info, await ListOneAsync(sessions, connections, policy, s, caller.Subject, cancellationToken).ConfigureAwait(false), caller,
            cancellationToken).ConfigureAwait(false))).ConfigureAwait(false);
        return new ListToolsResult { Tools = [.. lists.SelectMany(l => l)] };
    }

    private static async Task<IEnumerable<Tool>> ListOneAsync(
        BackendSessions sessions, ConnectionsClient connections, AccessRules policy, BackendSessions.ServerEntry server, string? subject,
        CancellationToken cancellationToken) {
        var info = server.Info;
        try {
            if (server.Shared is { } shared) {
                return await OfferedAsync(policy, info, await shared.ListToolsAsync(cancellationToken).ConfigureAwait(false), cancellationToken)
                    .ConfigureAwait(false);
            }
            if (subject is null) {
                return [];
            }
            var access = await connections.GetAccessAsync(subject, info, null, cancellationToken).ConfigureAwait(false);
            if (access.State != ConnectionState.Connected) {
                return [ConnectTools.ConnectToolFor(info, access.State)];
            }
            var tools = await sessions.UserBackend(info, subject).ListToolsAsync(cancellationToken).ConfigureAwait(false);
            return await OfferedAsync(policy, info, tools, cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            if (subject is not null && server.Shared is null
                && await ConnectTools.AccessOrNullAsync(connections, subject, info, cancellationToken).ConfigureAwait(false) is { State: not ConnectionState.Connected } access) {
                return [ConnectTools.ConnectToolFor(info, access.State)];
            }
            LogListFailed(sessions.Logger, ex, info.Name);
            return [];
        }
    }

    private static async Task<IEnumerable<Tool>> OfferedAsync(
        AccessRules policy, McpServerInfo info, IReadOnlyList<Tool> tools, CancellationToken cancellationToken) {
        await policy.RecordToolsAsync(info.Id,
            [.. tools.Select(t => new SeenTool(t.Name, t.Description, t.Title ?? t.Annotations?.Title, t.Annotations?.ReadOnlyHint, t.Annotations?.DestructiveHint))],
            cancellationToken).ConfigureAwait(false);
        var offered = new List<Tool>(tools.Count);
        foreach (var tool in tools) {
            if (await policy.IsOfferedAsync(info.Id, tool.Name, cancellationToken).ConfigureAwait(false)) {
                var change = await policy.OverrideAsync(info.Id, tool.Name, cancellationToken).ConfigureAwait(false);
                offered.Add(Overridden(Prefixed(info.Name, tool), change));
            }
        }
        return offered;
    }

    private static Tool Overridden(Tool tool, ToolOverride change) {
        if (!change.IsSet) {
            return tool;
        }
        tool.Title = change.Title ?? tool.Title;
        tool.Description = change.Description ?? tool.Description;
        if (change.ReadOnlyHint is not null || change.DestructiveHint is not null || change.Title is not null) {
            var annotations = tool.Annotations ?? new ToolAnnotations();
            tool.Annotations = new ToolAnnotations {
                Title = change.Title ?? annotations.Title,
                ReadOnlyHint = change.ReadOnlyHint ?? annotations.ReadOnlyHint,
                DestructiveHint = change.DestructiveHint ?? annotations.DestructiveHint,
                IdempotentHint = annotations.IdempotentHint,
                OpenWorldHint = annotations.OpenWorldHint,
            };
        }
        return tool;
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
