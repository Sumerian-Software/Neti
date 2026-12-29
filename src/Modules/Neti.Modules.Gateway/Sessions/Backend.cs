using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Neti.Modules.Gateway;

/// <summary>
/// One backend MCP server session: a lazily opened client, reopened after a failure, and its cached tool list.
/// Shared by every user, or one user's own when <paramref name="httpClient"/> carries their credentials; it owns that client.
/// </summary>
internal sealed partial class Backend(
    string name, Uri url, TimeSpan toolCacheDuration, TimeProvider time, ILoggerFactory loggers, BackendHealth health, HttpClient httpClient)
    : IAsyncDisposable {
    private readonly SemaphoreSlim _connectGate = new(1, 1);
    private readonly ConcurrentDictionary<string, Func<ProgressNotificationValue, ValueTask>> _progress = new(StringComparer.Ordinal);
    private readonly ILogger _logger = loggers.CreateLogger<Backend>();
    private readonly Lock _gate = new();
    private Connection? _connection;
    private (IReadOnlyList<Tool> Tools, DateTimeOffset At)? _tools;

    public string Name => name;

    public Uri Url => url;

    public async ValueTask<IReadOnlyList<Tool>> ListToolsAsync(CancellationToken cancellationToken) {
        if (_tools is { } cached && time.GetUtcNow() - cached.At < toolCacheDuration) {
            return cached.Tools;
        }
        var tools = new List<Tool>();
        string? cursor = null;
        Connection? connection = null;
        try {
            connection = await ConnectAsync(cancellationToken).ConfigureAwait(false);
            do {
                var page = await connection.Client.ListToolsAsync(new ListToolsRequestParams { Cursor = cursor }, cancellationToken)
                    .ConfigureAwait(false);
                tools.AddRange(page.Tools);
                cursor = page.NextCursor;
            } while (cursor is not null);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            health.Failed(name, ex);
            Retire(connection);
            throw;
        } finally {
            await ReleaseAsync(connection).ConfigureAwait(false);
        }
        health.Succeeded(name);
        _tools = (tools, time.GetUtcNow());
        return tools;
    }

    /// <summary>
    /// Runs a tool. Progress the server reports is passed to <paramref name="onProgress"/>; the server is given a token of
    /// Neti's own, so callers sharing this session never see each other's progress. Throws <see cref="CallNotRunException"/>
    /// only when the tool can't have run; after any other failure its outcome is unknown. With <paramref name="canAsk"/> the
    /// server may ask the person a question instead of answering (<see cref="InputRelay.Asked"/>).
    /// </summary>
    public async ValueTask<CallToolResult> CallToolAsync(
        CallToolRequestParams request, bool canAsk, Func<ProgressNotificationValue, ValueTask>? onProgress, CancellationToken cancellationToken) {
        string? token = null;
        if (onProgress is not null) {
            token = "neti-" + Guid.NewGuid().ToString("N");
            _progress[token] = onProgress;
        }
        var meta = request.Meta?.DeepClone().AsObject() ?? [];
        meta.Remove("progressToken");
        if (token is not null) {
            meta["progressToken"] = token;
        }
        InputRelay.Declare(meta, canAsk);
        request.Meta = meta.Count == 0 ? null : meta;
        Connection? connection = null;
        try {
            connection = await ConnectAsync(cancellationToken).ConfigureAwait(false);
            var result = await connection.Client.CallToolAsync(request, cancellationToken).ConfigureAwait(false);
            health.Succeeded(name);
            return result;
        } catch (ModelContextProtocol.McpException) {
            health.Succeeded(name);
            throw;
        } catch (AnswerTooLargeException) {
            health.Succeeded(name);
            throw;
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            health.Failed(name, ex);
            Retire(connection);
            if (connection is null || NeverRan(ex)) {
                throw new CallNotRunException(ex);
            }
            throw;
        } finally {
            await ReleaseAsync(connection).ConfigureAwait(false);
            if (token is not null) {
                _progress.TryRemove(token, out _);
            }
        }
    }

    /// <summary>Closes the connection so the next call opens a new one.</summary>
    public ValueTask ReconnectAsync() => CloseAsync();

    public async ValueTask DisposeAsync() {
        await CloseAsync().ConfigureAwait(false);
        _connectGate.Dispose();
        httpClient.Dispose();
    }

    /// <summary>The open connection, or a new one. The caller releases it when done.</summary>
    private async ValueTask<Connection> ConnectAsync(CancellationToken cancellationToken) {
        if (Join() is { } existing) {
            return existing;
        }
        await _connectGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try {
            if (Join() is { } raced) {
                return raced;
            }
            var transportOptions = new HttpClientTransportOptions { Endpoint = url, Name = name };
#pragma warning disable CA2000 // The client takes ownership of the transport and disposes it.
            var transport = new InputRelay.Transport(new HttpClientTransport(transportOptions, httpClient, loggers, ownsHttpClient: false));
#pragma warning restore CA2000
            var client = await McpClient.CreateAsync(transport, new McpClientOptions {
                ClientInfo = new Implementation { Name = "neti", Version = "1.0" },
            }, loggers, cancellationToken).ConfigureAwait(false);
            client.RegisterNotificationHandler(NotificationMethods.ToolListChangedNotification, (_, _) => {
                _tools = null;
                return ValueTask.CompletedTask;
            });
            client.RegisterNotificationHandler(NotificationMethods.ProgressNotification, RelayProgressAsync);
            LogConnected(_logger, name, url);
            lock (_gate) {
                return _connection = new Connection(client) { Calls = 1 };
            }
        } finally {
            _connectGate.Release();
        }
    }

    private Connection? Join() {
        lock (_gate) {
            if (_connection is { } open) {
                open.Calls++;
            }
            return _connection;
        }
    }

    /// <summary>Keeps new calls off a connection that failed; it closes when the calls still using it finish.</summary>
    private void Retire(Connection? failed) {
        lock (_gate) {
            if (failed is null || !ReferenceEquals(_connection, failed)) {
                return;
            }
            _connection = null;
            _tools = null;
        }
        LogReset(_logger, name);
    }

    private async ValueTask ReleaseAsync(Connection? connection) {
        if (connection is null) {
            return;
        }
        lock (_gate) {
            if (--connection.Calls > 0 || ReferenceEquals(_connection, connection)) {
                return;
            }
        }
        await connection.Client.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>Whether the failure shows the request was turned away or never sent, so the tool can't have run.</summary>
    private static bool NeverRan(Exception error) {
        for (var cause = error; cause is not null; cause = cause.InnerException) {
            if (cause is ConnectionRequiredException or ServerSignInException) {
                return true;
            }
            if (cause is HttpRequestException http) {
                return http.HttpRequestError is HttpRequestError.NameResolutionError or HttpRequestError.ConnectionError or HttpRequestError.SecureConnectionError
                    || http.StatusCode is >= HttpStatusCode.BadRequest and < HttpStatusCode.InternalServerError and not HttpStatusCode.RequestTimeout;
            }
        }
        return false;
    }

    private async ValueTask RelayProgressAsync(JsonRpcNotification notification, CancellationToken cancellationToken) {
        var progress = notification.Params?.Deserialize<ProgressNotificationParams>(McpJsonUtilities.DefaultOptions);
        if (progress?.ProgressToken.Token is string token && _progress.TryGetValue(token, out var relay)) {
            await relay(progress.Progress).ConfigureAwait(false);
        }
    }

    /// <summary>Closes the connection at once, ending calls still using it.</summary>
    private async ValueTask CloseAsync() {
        Connection? open;
        lock (_gate) {
            (open, _connection, _tools) = (_connection, null, null);
        }
        if (open is not null) {
            await open.Client.DisposeAsync().ConfigureAwait(false);
        }
    }

    private sealed class Connection(McpClient client) {
        public McpClient Client { get; } = client;

        /// <summary>Requests using it now; guarded by the backend's lock.</summary>
        public int Calls { get; set; }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Connected to backend {Backend} at {Url}")]
    private static partial void LogConnected(ILogger logger, string backend, Uri url);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} failed; its connection will be reopened")]
    private static partial void LogReset(ILogger logger, string backend);
}
