using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Neti.Modules.Gateway;

/// <summary>
/// One backend MCP server session: a lazily opened client, reopened after a failure, and its cached tool list.
/// Shared by every user, or one user's own when <paramref name="httpClient"/> carries their credentials.
/// </summary>
internal sealed partial class Backend(
    string name, Uri url, TimeSpan toolCacheDuration, TimeProvider time, ILoggerFactory loggers, BackendHealth health, HttpClient? httpClient = null)
    : IAsyncDisposable {
    private readonly SemaphoreSlim _connectGate = new(1, 1);
    private readonly ConcurrentDictionary<string, Func<ProgressNotificationValue, ValueTask>> _progress = new(StringComparer.Ordinal);
    private readonly ILogger _logger = loggers.CreateLogger<Backend>();
    private McpClient? _client;
    private (IReadOnlyList<Tool> Tools, DateTimeOffset At)? _tools;

    public string Name => name;

    public Uri Url => url;

    public async ValueTask<IReadOnlyList<Tool>> ListToolsAsync(CancellationToken cancellationToken) {
        if (_tools is { } cached && time.GetUtcNow() - cached.At < toolCacheDuration) {
            return cached.Tools;
        }
        var tools = new List<Tool>();
        string? cursor = null;
        try {
            var client = await ConnectAsync(cancellationToken).ConfigureAwait(false);
            do {
                var page = await client.ListToolsAsync(new ListToolsRequestParams { Cursor = cursor }, cancellationToken)
                    .ConfigureAwait(false);
                tools.AddRange(page.Tools);
                cursor = page.NextCursor;
            } while (cursor is not null);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            health.Failed(name, ex);
            await ResetAsync().ConfigureAwait(false);
            throw;
        }
        health.Succeeded(name);
        _tools = (tools, time.GetUtcNow());
        return tools;
    }

    /// <summary>
    /// Runs a tool. Progress the server reports is passed to <paramref name="onProgress"/>; the server is given a token of
    /// Neti's own, so callers sharing this session never see each other's progress.
    /// </summary>
    public async ValueTask<CallToolResult> CallToolAsync(
        CallToolRequestParams request, Func<ProgressNotificationValue, ValueTask>? onProgress, CancellationToken cancellationToken) {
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
        request.Meta = meta.Count == 0 ? null : meta;
        try {
            var client = await ConnectAsync(cancellationToken).ConfigureAwait(false);
            var result = await client.CallToolAsync(request, cancellationToken).ConfigureAwait(false);
            health.Succeeded(name);
            return result;
        } catch (ModelContextProtocol.McpException) {
            health.Succeeded(name);
            throw;
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            health.Failed(name, ex);
            await ResetAsync().ConfigureAwait(false);
            throw;
        } finally {
            if (token is not null) {
                _progress.TryRemove(token, out _);
            }
        }
    }

    /// <summary>Closes the connection so the next call opens a new one.</summary>
    public ValueTask ReconnectAsync() => ResetAsync();

    public async ValueTask DisposeAsync() {
        await ResetAsync().ConfigureAwait(false);
        _connectGate.Dispose();
        httpClient?.Dispose();
    }

    private async ValueTask<McpClient> ConnectAsync(CancellationToken cancellationToken) {
        if (Volatile.Read(ref _client) is { } existing) {
            return existing;
        }
        await _connectGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try {
            if (_client is { } raced) {
                return raced;
            }
            var transportOptions = new HttpClientTransportOptions { Endpoint = url, Name = name };
#pragma warning disable CA2000 // The client takes ownership of the transport and disposes it.
            var transport = httpClient is null
                ? new HttpClientTransport(transportOptions, loggers)
                : new HttpClientTransport(transportOptions, httpClient, loggers, ownsHttpClient: false);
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
            Volatile.Write(ref _client, client);
            return client;
        } finally {
            _connectGate.Release();
        }
    }

    private async ValueTask RelayProgressAsync(JsonRpcNotification notification, CancellationToken cancellationToken) {
        var progress = notification.Params?.Deserialize<ProgressNotificationParams>(McpJsonUtilities.DefaultOptions);
        if (progress?.ProgressToken.Token is string token && _progress.TryGetValue(token, out var relay)) {
            await relay(progress.Progress).ConfigureAwait(false);
        }
    }

    private async ValueTask ResetAsync() {
        _tools = null;
        if (Interlocked.Exchange(ref _client, null) is { } client) {
            LogReset(_logger, name);
            await client.DisposeAsync().ConfigureAwait(false);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Connected to backend {Backend} at {Url}")]
    private static partial void LogConnected(ILogger logger, string backend, Uri url);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} failed; its connection will be reopened")]
    private static partial void LogReset(ILogger logger, string backend);
}
