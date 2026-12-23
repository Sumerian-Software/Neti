using System.Collections.Concurrent;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Neti.Abstractions.Security;

namespace Neti.Modules.Gateway;

/// <summary>The MCP client sessions open on this node, by user, so they can be told when their tool list changes.</summary>
public sealed partial class ClientSessions {
    private static readonly TimeSpan NotifyTimeout = TimeSpan.FromSeconds(5);
    private readonly ConcurrentDictionary<McpServer, string?> _sessions = new();
    private readonly ConcurrentDictionary<McpServer, bool> _lean = new();
    private readonly ILogger _logger;

    private readonly ToolChangeStreams _streams;

    internal ClientSessions(ToolChangeStreams streams, ILogger<ClientSessions> logger) => (_streams, _logger) = (streams, logger);

    internal async Task RunAsync(HttpContext http, McpServer server, CancellationToken cancellationToken) {
        _sessions[server] = http.User.FindFirst(NetiClaims.Subject)?.Value;
        if (LeanTools.IsLeanPath(http.Request.Path)) {
            _lean[server] = true;
        }
        try {
            await server.RunAsync(cancellationToken).ConfigureAwait(false);
        } finally {
            _sessions.TryRemove(server, out _);
            _lean.TryRemove(server, out _);
        }
    }

    /// <summary>Whether the session was opened on the lean endpoint.</summary>
    internal bool IsLean(McpServer server) => _lean.ContainsKey(server);

    /// <summary>Sends tools/list_changed to the sessions and streams of one user, or of everyone when <paramref name="subject"/> is null.</summary>
    internal Task ToolsChangedAsync(string? subject) {
        _streams.ToolsChanged(subject);
        return Task.WhenAll(_sessions.Where(s => (subject is null || s.Value == subject) && !_lean.ContainsKey(s.Key)).Select(s => NotifyAsync(s.Key)));
    }

    private async Task NotifyAsync(McpServer server) {
        using var timeout = new CancellationTokenSource(NotifyTimeout);
        try {
            await server.SendNotificationAsync(NotificationMethods.ToolListChangedNotification, timeout.Token).ConfigureAwait(false);
        } catch (Exception ex) when (ex is OperationCanceledException or InvalidOperationException or IOException or ObjectDisposedException) {
            LogNotifyFailed(_logger, server.SessionId, ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "Could not tell session {SessionId} its tool list changed")]
    private static partial void LogNotifyFailed(ILogger logger, string? sessionId, Exception exception);
}
