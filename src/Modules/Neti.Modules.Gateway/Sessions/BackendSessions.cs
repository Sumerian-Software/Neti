using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>
/// This node's sessions with backend servers. Servers without credentials or with an API key share one session;
/// per-user OAuth servers get a session per user carrying that user's own token. Public only so Wolverine's
/// generated handlers can reach it.
/// </summary>
public sealed partial class BackendSessions : IAsyncDisposable {
    private readonly RegistryClient _directory;
    private readonly RegistryClient _secrets;
    private readonly ConnectionsClient _connections;
    private readonly GatewayOptions _options;
    private readonly TimeProvider _time;
    private readonly ILoggerFactory _loggers;
    private readonly ILogger<BackendSessions> _logger;
    private readonly BackendHealth _health;
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private readonly Lock _userGate = new();
    private readonly Dictionary<(string Server, string Subject), UserSession> _userSessions = [];
    private Dictionary<string, ServerEntry> _servers = new(StringComparer.Ordinal);
    private DateTimeOffset _loadedAt = DateTimeOffset.MinValue;

    internal BackendSessions(
        RegistryClient directory, RegistryClient secrets, ConnectionsClient connections, IOptions<GatewayOptions> options,
        TimeProvider time, ILoggerFactory loggers, BackendHealth health) {
        _health = health;
        health.OpenSessions = OpenSessions;
        _directory = directory;
        _secrets = secrets;
        _connections = connections;
        _options = options.Value;
        _time = time;
        ConnectPrompts = new ConnectPrompts(time);
        _loggers = loggers;
        _logger = loggers.CreateLogger<BackendSessions>();
    }

    internal ILogger Logger => _logger;

    internal GatewayOptions Options => _options;

    internal ConnectPrompts ConnectPrompts { get; }

    private int OpenSessions(string server) {
        lock (_userGate) {
            return _userSessions.Keys.Count(k => k.Server == server)
                + (_servers.TryGetValue(server, out var entry) && entry.Shared is not null ? 1 : 0);
        }
    }

    /// <summary>Closes every connection this node has to a server; a shared one is opened again and listed at once.</summary>
    public async Task ReconnectAsync(string server, CancellationToken cancellationToken) {
        List<Backend> users;
        lock (_userGate) {
            users = [.. _userSessions.Where(p => p.Key.Server == server).Select(p => p.Value.Backend)];
            foreach (var key in _userSessions.Keys.Where(k => k.Server == server).ToList()) {
                _userSessions.Remove(key);
            }
        }
        foreach (var backend in users) {
            await backend.DisposeAsync().ConfigureAwait(false);
        }
        if (_servers.TryGetValue(server, out var entry) && entry.Shared is { } shared) {
            await shared.ReconnectAsync().ConfigureAwait(false);
            try {
                await shared.ListToolsAsync(cancellationToken).ConfigureAwait(false);
            } catch (Exception ex) when (ex is not OperationCanceledException) {
                LogReconnectFailed(_logger, ex, server);
            }
        }
    }

    /// <summary>Reload the backend list before the next request.</summary>
    public void Invalidate() => _loadedAt = DateTimeOffset.MinValue;

    /// <summary>Close a user's own session with a server, so the next call opens one with their current token.</summary>
    public async ValueTask ForgetAsync(string subject, Guid serverId) {
        ConnectPrompts.Forget(subject, serverId);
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

    /// <summary>The enabled servers, reloaded from the registry at most every refresh interval.</summary>
    internal async ValueTask<IReadOnlyDictionary<string, ServerEntry>> CurrentAsync(CancellationToken cancellationToken) {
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
                    && existing.Info.Auth.Mode == info.Auth.Mode && (info.Auth.Mode == McpAuthMode.None || existing.Info.Version == info.Version)) {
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
        if (info.Auth.Mode == McpAuthMode.ClientCredentials) {
#pragma warning disable CA2000 // The backend owns the client and disposes it when retired.
            return new Backend(info.Name, info.Url, _options.ToolListCacheDuration, _time, _loggers, _health,
                Http(new UserBearerHandler(info.Url, async (rejected, ct) => {
                    var access = await _connections.GetServerAccessAsync(info, rejected, ct).ConfigureAwait(false);
                    return access.AccessToken ?? throw new ServerSignInException(access.Error);
                })));
#pragma warning restore CA2000
        }
        if (info.Auth.Mode != McpAuthMode.ApiKey) {
#pragma warning disable CA2000 // The backend owns the client and disposes it when retired.
            return new Backend(info.Name, info.Url, _options.ToolListCacheDuration, _time, _loggers, _health, Http(new SocketsHttpHandler()));
#pragma warning restore CA2000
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
        var http = Http(new ApiKeyHandler(info.Url, header, key));
#pragma warning restore CA2000
        return new Backend(info.Name, info.Url, _options.ToolListCacheDuration, _time, _loggers, _health, http);
    }

#pragma warning disable CA2000 // The client owns its handlers.
    private HttpClient Http(HttpMessageHandler handler) =>
        new(new ResponseLimitHandler(handler, _options.MaxResultBytes)) { Timeout = _options.ToolCallTimeout };
#pragma warning restore CA2000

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

    /// <summary>The user's own session with a per-user OAuth server, opened on first use.</summary>
    internal Backend UserBackend(McpServerInfo info, string subject) {
        lock (_userGate) {
            if (_userSessions.TryGetValue((info.Name, subject), out var existing) && existing.Url == info.Url) {
                existing.LastUsed = _time.GetUtcNow();
                return existing.Backend;
            }
#pragma warning disable CA2000 // The session owns the client and backend, and disposes them when it closes.
            var http = Http(new UserBearerHandler(info.Url, async (rejected, ct) => {
                var access = await _connections.GetAccessAsync(subject, info, rejected, ct).ConfigureAwait(false);
                return access.State == ConnectionState.Connected ? access.AccessToken : null;
            }));
            var session = new UserSession(new Backend(info.Name, info.Url, _options.ToolListCacheDuration, _time, _loggers, _health, http), info.Url) {
                LastUsed = _time.GetUtcNow(),
            };
#pragma warning restore CA2000
            _userSessions[(info.Name, subject)] = session;
            LogUserSessionOpened(_logger, info.Name, subject);
            return session.Backend;
        }
    }

    internal sealed record ServerEntry(McpServerInfo Info, Backend? Shared);

    private sealed class UserSession(Backend backend, Uri url) {
        public Backend Backend { get; } = backend;

        public Uri Url { get; } = url;

        public DateTimeOffset LastUsed { get; set; }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} still fails after reconnecting")]
    private static partial void LogReconnectFailed(ILogger logger, Exception ex, string backend);

    [LoggerMessage(Level = LogLevel.Error, Message = "Backend {Backend} uses an API key that cannot be read; leaving it out")]
    private static partial void LogApiKeyUnreadable(ILogger logger, Exception? ex, string backend);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Opened the {Backend} session of {Subject}")]
    private static partial void LogUserSessionOpened(ILogger logger, string backend, string subject);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Closed the {Backend} session of {Subject}")]
    private static partial void LogUserSessionClosed(ILogger logger, string backend, string subject);
}
