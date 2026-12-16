using System.Security.Claims;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using Neti.Abstractions.Security;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>
/// Presents every enabled registered server's tools as one list, named <c>&lt;server&gt;__&lt;tool&gt;</c>, and routes
/// calls by that prefix. Servers without credentials share one session; per-user OAuth servers get a session per
/// user carrying that user's own token, and until the user connects they show only a <c>&lt;server&gt;__connect</c>
/// tool. Public only so Wolverine's generated handlers can reach it.
/// </summary>
public sealed partial class BackendGateway : IAsyncDisposable {
    internal const string ConnectTool = "connect";
    private static readonly JsonElement EmptySchema = JsonElement.Parse("""{"type":"object","properties":{}}""");
    private readonly IMcpServerDirectory _directory;
    private readonly IMcpServerSecrets _secrets;
    private readonly IUserConnections _connections;
    private readonly GatewayOptions _options;
    private readonly TimeProvider _time;
    private readonly ILoggerFactory _loggers;
    private readonly ILogger<BackendGateway> _logger;
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private readonly Lock _userGate = new();
    private readonly Dictionary<(string Server, string Subject), UserSession> _userSessions = [];
    private Dictionary<string, ServerEntry> _servers = new(StringComparer.Ordinal);
    private DateTimeOffset _loadedAt = DateTimeOffset.MinValue;

    internal BackendGateway(
        IMcpServerDirectory directory, IMcpServerSecrets secrets, IUserConnections connections, IOptions<GatewayOptions> options,
        TimeProvider time, ILoggerFactory loggers) {
        _directory = directory;
        _secrets = secrets;
        _connections = connections;
        _options = options.Value;
        _time = time;
        _loggers = loggers;
        _logger = loggers.CreateLogger<BackendGateway>();
    }

    /// <summary>Reload the backend list before the next request.</summary>
    public void Invalidate() => _loadedAt = DateTimeOffset.MinValue;

    /// <summary>Close a user's own session with a server, so the next call opens one with their current token.</summary>
    public async ValueTask ForgetAsync(string subject, Guid serverId) {
        var server = _servers.Values.FirstOrDefault(s => s.Info.Id == serverId);
        if (server is null) {
            return;
        }
        UserSession? session;
        lock (_userGate) {
            if (_userSessions.Remove((server.Info.Name, subject), out session)) {
                LogUserSessionClosed(_logger, server.Info.Name, subject);
            }
        }
        if (session is not null) {
            await session.Backend.DisposeAsync().ConfigureAwait(false);
        }
    }

    internal async ValueTask<ListToolsResult> ListToolsAsync(ClaimsPrincipal? user, CancellationToken cancellationToken) {
        var servers = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        var subject = user?.FindFirst(NetiClaims.Subject)?.Value;
        var lists = await Task.WhenAll(servers.Values.Select(s => ListOneAsync(s, subject, cancellationToken))).ConfigureAwait(false);
        return new ListToolsResult { Tools = [.. lists.SelectMany(l => l)] };
    }

    internal async ValueTask<CallToolResult> CallToolAsync(
        ClaimsPrincipal? user, CallToolRequestParams request, bool urlElicitation, CancellationToken cancellationToken) {
        var servers = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        var separator = request.Name.IndexOf(McpServerNames.ToolSeparator, StringComparison.Ordinal);
        if (separator <= 0 || !servers.TryGetValue(request.Name[..separator], out var server)) {
            return Error($"Unknown tool \"{request.Name}\".");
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
                return Error($"Tools of \"{info.Name}\" act as the signed-in user, and this session has none.");
            }
            UpstreamAccess access;
            try {
                access = await _connections.GetAccessAsync(subject, info, null, cancellationToken).ConfigureAwait(false);
            } catch (Exception ex) when (ex is not OperationCanceledException) {
                LogCallFailed(_logger, ex, info.Name, forwarded.Name);
                return Error($"The sign-in service of \"{info.Name}\" is unavailable: tool \"{request.Name}\" was not run. Retry the call.");
            }
            if (access.State != ConnectionState.Connected) {
                return ConnectionRequired(info, access.State, forwarded.Name, urlElicitation);
            }
            backend = UserBackend(info, subject);
            if (forwarded.Name == ConnectTool && !await HasToolAsync(backend, ConnectTool, cancellationToken).ConfigureAwait(false)) {
                return Text($"Your {Display(info)} account is already connected. Its tools are listed as {info.Name}{McpServerNames.ToolSeparator}<tool>.");
            }
        }

        try {
            return await backend.CallToolAsync(forwarded, cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException and not McpException) {
            if (subject is not null) {
                var access = await AccessOrNullAsync(subject, info, cancellationToken).ConfigureAwait(false);
                if (access is { State: not ConnectionState.Connected }) {
                    return ConnectionRequired(info, access.State, forwarded.Name, urlElicitation);
                }
            }
            LogCallFailed(_logger, ex, info.Name, forwarded.Name);
            return Error($"Backend \"{info.Name}\" is unavailable: tool \"{request.Name}\" was not run. Retry the call.");
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync() {
        foreach (var server in _servers.Values) {
            if (server.Shared is not null) {
                await server.Shared.DisposeAsync().ConfigureAwait(false);
            }
        }
        List<UserSession> sessions;
        lock (_userGate) {
            sessions = [.. _userSessions.Values];
            _userSessions.Clear();
        }
        foreach (var session in sessions) {
            await session.Backend.DisposeAsync().ConfigureAwait(false);
        }
        _refreshGate.Dispose();
    }

    private async ValueTask<IReadOnlyDictionary<string, ServerEntry>> CurrentAsync(CancellationToken cancellationToken) {
        if (_time.GetUtcNow() - _loadedAt < _options.BackendRefreshInterval) {
            return _servers;
        }
        await _refreshGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try {
            if (_time.GetUtcNow() - _loadedAt < _options.BackendRefreshInterval) {
                return _servers;
            }
            var servers = await _directory.ListAsync(cancellationToken).ConfigureAwait(false);
            var next = new Dictionary<string, ServerEntry>(StringComparer.Ordinal);
            foreach (var info in servers.Where(s => s.Enabled)) {
                if (info.Auth.Mode == McpAuthMode.OAuth) {
                    next[info.Name] = new ServerEntry(info, null);
                    continue;
                }
                if (_servers.TryGetValue(info.Name, out var existing) && existing.Shared is not null && existing.Info.Url == info.Url
                    && existing.Info.Auth.Mode == info.Auth.Mode && (info.Auth.Mode != McpAuthMode.ApiKey || existing.Info.Version == info.Version)) {
                    next[info.Name] = existing with { Info = info };
                } else if (await SharedBackendAsync(info, cancellationToken).ConfigureAwait(false) is { } backend) {
                    next[info.Name] = new ServerEntry(info, backend);
                }
            }
            var retired = _servers.Values
                .Where(s => s.Shared is not null && (!next.TryGetValue(s.Info.Name, out var kept) || !ReferenceEquals(kept.Shared, s.Shared)))
                .Select(s => s.Shared!)
                .ToList();
            _servers = next;
            _loadedAt = _time.GetUtcNow();
            retired.AddRange(RetireUserSessions(next));
            foreach (var backend in retired) {
                await backend.DisposeAsync().ConfigureAwait(false);
            }
            return next;
        } finally {
            _refreshGate.Release();
        }
    }

    /// <summary>One session for every user: without credentials, or with the server's API key. Null when the key is unreadable.</summary>
    private async Task<Backend?> SharedBackendAsync(McpServerInfo info, CancellationToken cancellationToken) {
        if (info.Auth.Mode != McpAuthMode.ApiKey) {
            return new Backend(info.Name, info.Url, _options.ToolListCacheDuration, _time, _loggers);
        }
        string? key;
        try {
            key = await _secrets.GetApiKeyAsync(info.Id, cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            LogApiKeyUnreadable(_logger, ex, info.Name);
            return null;
        }
        if (key is null || info.Auth.ApiKeyHeader is not { } header) {
            LogApiKeyUnreadable(_logger, null, info.Name);
            return null;
        }
#pragma warning disable CA2000 // The backend owns the client and disposes it when retired.
        var http = new HttpClient(new ApiKeyHandler(info.Url, header, key));
#pragma warning restore CA2000
        return new Backend(info.Name, info.Url, _options.ToolListCacheDuration, _time, _loggers, http);
    }

    /// <summary>Sessions of servers that are gone, moved or no longer per-user, and sessions left idle.</summary>
    private List<Backend> RetireUserSessions(Dictionary<string, ServerEntry> servers) {
        var idleSince = _time.GetUtcNow() - _options.UserSessionIdleTimeout;
        var retired = new List<Backend>();
        lock (_userGate) {
            foreach (var (key, session) in _userSessions.ToList()) {
                var current = servers.GetValueOrDefault(key.Server);
                if (current is null || current.Shared is not null || current.Info.Url != session.Url || session.LastUsed < idleSince) {
                    _userSessions.Remove(key);
                    retired.Add(session.Backend);
                }
            }
        }
        return retired;
    }

    private Backend UserBackend(McpServerInfo info, string subject) {
        lock (_userGate) {
            if (_userSessions.TryGetValue((info.Name, subject), out var existing) && existing.Url == info.Url) {
                existing.LastUsed = _time.GetUtcNow();
                return existing.Backend;
            }
#pragma warning disable CA2000 // The session owns the client and backend, and disposes them when it closes.
            var http = new HttpClient(new UserBearerHandler(info.Url, async (rejected, ct) => {
                var access = await _connections.GetAccessAsync(subject, info, rejected, ct).ConfigureAwait(false);
                return access.State == ConnectionState.Connected ? access.AccessToken : null;
            }));
            var session = new UserSession(new Backend(info.Name, info.Url, _options.ToolListCacheDuration, _time, _loggers, http), info.Url) {
                LastUsed = _time.GetUtcNow(),
            };
#pragma warning restore CA2000
            _userSessions[(info.Name, subject)] = session;
            LogUserSessionOpened(_logger, info.Name, subject);
            return session.Backend;
        }
    }

    private async Task<IEnumerable<Tool>> ListOneAsync(ServerEntry server, string? subject, CancellationToken cancellationToken) {
        var info = server.Info;
        try {
            if (server.Shared is { } shared) {
                return (await shared.ListToolsAsync(cancellationToken).ConfigureAwait(false)).Select(t => Prefixed(info.Name, t));
            }
            if (subject is null) {
                return [];
            }
            var access = await _connections.GetAccessAsync(subject, info, null, cancellationToken).ConfigureAwait(false);
            if (access.State != ConnectionState.Connected) {
                return [ConnectToolFor(info, access.State)];
            }
            var tools = await UserBackend(info, subject).ListToolsAsync(cancellationToken).ConfigureAwait(false);
            return tools.Select(t => Prefixed(info.Name, t));
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            if (subject is not null && server.Shared is null
                && await AccessOrNullAsync(subject, info, cancellationToken).ConfigureAwait(false) is { State: not ConnectionState.Connected } access) {
                return [ConnectToolFor(info, access.State)];
            }
            LogListFailed(_logger, ex, info.Name);
            return [];
        }
    }

    private async Task<UpstreamAccess?> AccessOrNullAsync(string subject, McpServerInfo info, CancellationToken cancellationToken) {
        try {
            return await _connections.GetAccessAsync(subject, info, null, cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            return null;
        }
    }

    private static async Task<bool> HasToolAsync(Backend backend, string name, CancellationToken cancellationToken) {
        try {
            return (await backend.ListToolsAsync(cancellationToken).ConfigureAwait(false)).Any(t => t.Name == name);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            return true;
        }
    }

    private CallToolResult ConnectionRequired(McpServerInfo info, ConnectionState state, string tool, bool urlElicitation) {
        var url = _connections.ConnectUrl(info).ToString();
        var why = state == ConnectionState.ReconnectRequired
            ? $"Your {Display(info)} connection has expired or was revoked."
            : $"Tools of {Display(info)} act as you, and your account is not connected yet.";
        if (tool == ConnectTool) {
            return Text($"{why} Open this link in a browser to connect, then try again: {url}");
        }
        if (urlElicitation) {
            throw new UrlElicitationRequiredException($"{why} Connect your account, then retry.", [
                new ElicitRequestParams {
                    Mode = "url",
                    ElicitationId = Guid.NewGuid().ToString("N"),
                    Url = url,
                    Message = $"Connect your {Display(info)} account so Neti can use its tools as you.",
                },
            ]);
        }
        return Error($"{why} Open this link in a browser to connect, then retry \"{info.Name}{McpServerNames.ToolSeparator}{tool}\": {url}");
    }

    private static Tool ConnectToolFor(McpServerInfo info, ConnectionState state) => new() {
        Name = info.Name + McpServerNames.ToolSeparator + ConnectTool,
        Title = $"Connect {Display(info)}",
        Description = (state == ConnectionState.ReconnectRequired
                ? $"Your {Display(info)} connection has expired. "
                : $"{Display(info)} tools act as you and need your own account. ")
            + "Call this to get a link to open in a browser; after connecting, its tools appear here.",
        InputSchema = EmptySchema,
        Annotations = new ToolAnnotations { ReadOnlyHint = true, OpenWorldHint = false },
    };

    private static string Display(McpServerInfo info) => info.DisplayName ?? info.Name;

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

    private static CallToolResult Text(string message) => new() { Content = [new TextContentBlock { Text = message }] };

    private static CallToolResult Error(string message) => new() {
        IsError = true,
        Content = [new TextContentBlock { Text = message }],
    };

    private sealed record ServerEntry(McpServerInfo Info, Backend? Shared);

    private sealed class UserSession(Backend backend, Uri url) {
        public Backend Backend { get; } = backend;

        public Uri Url { get; } = url;

        public DateTimeOffset LastUsed { get; set; }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} could not list its tools; leaving them out")]
    private static partial void LogListFailed(ILogger logger, Exception ex, string backend);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} failed calling {Tool}")]
    private static partial void LogCallFailed(ILogger logger, Exception ex, string backend, string tool);

    [LoggerMessage(Level = LogLevel.Error, Message = "Backend {Backend} uses an API key that cannot be read; leaving it out")]
    private static partial void LogApiKeyUnreadable(ILogger logger, Exception? ex, string backend);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Opened the {Backend} session of {Subject}")]
    private static partial void LogUserSessionOpened(ILogger logger, string backend, string subject);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Closed the {Backend} session of {Subject}")]
    private static partial void LogUserSessionClosed(ILogger logger, string backend, string subject);
}

/// <summary>Reloads this node's backends when the registry changes.</summary>
public static class McpServersChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(McpServersChanged message, BackendGateway gateway) => gateway.Invalidate();
}

/// <summary>Closes a user's session with a server they connected or disconnected, on every node.</summary>
public static class UserBackendResetHandler {
    /// <summary>Wolverine handler.</summary>
    public static ValueTask Handle(UserConnectionChanged message, BackendGateway gateway) => gateway.ForgetAsync(message.Subject, message.ServerId);
}
