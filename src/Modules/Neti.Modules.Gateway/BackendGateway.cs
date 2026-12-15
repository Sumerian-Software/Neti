using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Protocol;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>
/// Presents every enabled registered server's tools as one list, named <c>&lt;server&gt;__&lt;tool&gt;</c>, and routes
/// calls by that prefix. Public only so Wolverine's generated handler can invalidate it.
/// </summary>
public sealed partial class BackendGateway : IAsyncDisposable {
    private readonly IMcpServerDirectory _directory;
    private readonly GatewayOptions _options;
    private readonly TimeProvider _time;
    private readonly ILoggerFactory _loggers;
    private readonly ILogger<BackendGateway> _logger;
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private Dictionary<string, Backend> _backends = new(StringComparer.Ordinal);
    private DateTimeOffset _loadedAt = DateTimeOffset.MinValue;

    internal BackendGateway(IMcpServerDirectory directory, IOptions<GatewayOptions> options, TimeProvider time, ILoggerFactory loggers) {
        _directory = directory;
        _options = options.Value;
        _time = time;
        _loggers = loggers;
        _logger = loggers.CreateLogger<BackendGateway>();
    }

    /// <summary>Reload the backend list before the next request.</summary>
    public void Invalidate() => _loadedAt = DateTimeOffset.MinValue;

    internal async ValueTask<ListToolsResult> ListToolsAsync(CancellationToken cancellationToken) {
        var backends = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        var lists = await Task.WhenAll(backends.Values.Select(b => ListOneAsync(b, cancellationToken))).ConfigureAwait(false);
        return new ListToolsResult { Tools = [.. lists.SelectMany(l => l)] };
    }

    internal async ValueTask<CallToolResult> CallToolAsync(CallToolRequestParams request, CancellationToken cancellationToken) {
        var backends = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        var separator = request.Name.IndexOf(McpServerNames.ToolSeparator, StringComparison.Ordinal);
        if (separator <= 0 || !backends.TryGetValue(request.Name[..separator], out var backend)) {
            return Error($"Unknown tool \"{request.Name}\".");
        }
        var forwarded = new CallToolRequestParams {
            Name = request.Name[(separator + McpServerNames.ToolSeparator.Length)..],
            Arguments = request.Arguments,
            Meta = request.Meta,
        };
        try {
            return await backend.CallToolAsync(forwarded, cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException and not ModelContextProtocol.McpException) {
            LogCallFailed(_logger, ex, backend.Name, forwarded.Name);
            return Error($"Backend \"{backend.Name}\" is unavailable: tool \"{request.Name}\" was not run. Retry the call.");
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync() {
        foreach (var backend in _backends.Values) {
            await backend.DisposeAsync().ConfigureAwait(false);
        }
        _refreshGate.Dispose();
    }

    private async ValueTask<IReadOnlyDictionary<string, Backend>> CurrentAsync(CancellationToken cancellationToken) {
        if (_time.GetUtcNow() - _loadedAt < _options.BackendRefreshInterval) {
            return _backends;
        }
        await _refreshGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try {
            if (_time.GetUtcNow() - _loadedAt < _options.BackendRefreshInterval) {
                return _backends;
            }
            var servers = await _directory.ListAsync(cancellationToken).ConfigureAwait(false);
            var next = new Dictionary<string, Backend>(StringComparer.Ordinal);
            var retired = new List<Backend>();
            foreach (var server in servers.Where(s => s.Enabled)) {
                next[server.Name] = _backends.TryGetValue(server.Name, out var existing) && existing.Url == server.Url
                    ? existing
                    : new Backend(server.Name, server.Url, _options.ToolListCacheDuration, _time, _loggers);
            }
            retired.AddRange(_backends.Values.Where(b => !next.TryGetValue(b.Name, out var kept) || !ReferenceEquals(kept, b)));
            _backends = next;
            _loadedAt = _time.GetUtcNow();
            foreach (var backend in retired) {
                await backend.DisposeAsync().ConfigureAwait(false);
            }
            return next;
        } finally {
            _refreshGate.Release();
        }
    }

    private async Task<IEnumerable<Tool>> ListOneAsync(Backend backend, CancellationToken cancellationToken) {
        try {
            var tools = await backend.ListToolsAsync(cancellationToken).ConfigureAwait(false);
            return tools.Select(t => Prefixed(backend.Name, t));
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            LogListFailed(_logger, ex, backend.Name);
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

    private static CallToolResult Error(string message) => new() {
        IsError = true,
        Content = [new TextContentBlock { Text = message }],
    };

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} could not list its tools; leaving them out")]
    private static partial void LogListFailed(ILogger logger, Exception ex, string backend);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Backend {Backend} failed calling {Tool}")]
    private static partial void LogCallFailed(ILogger logger, Exception ex, string backend, string tool);
}

/// <summary>Reloads this node's backends when the registry changes.</summary>
public static class McpServersChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(McpServersChanged message, BackendGateway gateway) => gateway.Invalidate();
}
