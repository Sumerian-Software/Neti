using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Neti.Abstractions.Security;

namespace Neti.Modules.Gateway;

/// <summary>
/// The <c>subscriptions/listen</c> streams open on this node, by user: how clients without a session are told their tool
/// list changed. Public only so Wolverine's generated handlers can take it.
/// </summary>
public sealed partial class ToolChangeStreams {
    // https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
    private static readonly byte[] KeepAlive = ":\n\n"u8.ToArray();
    private readonly ConcurrentDictionary<Channel<bool>, string> _streams = new();
    private readonly SignInsClient _signIns;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly TimeProvider _time;
    private readonly TimeSpan _keepAlive;
    private readonly ILogger _logger;

    internal ToolChangeStreams(SignInsClient signIns, IHostApplicationLifetime lifetime, TimeProvider time, IOptions<GatewayOptions> options,
        ILogger<ToolChangeStreams> logger) {
        _signIns = signIns;
        _lifetime = lifetime;
        _time = time;
        _keepAlive = options.Value.StreamKeepAliveInterval;
        _logger = logger;
    }

    /// <summary>Tells the streams of one user, or of everyone when <paramref name="subject"/> is null.</summary>
    internal void ToolsChanged(string? subject) {
        foreach (var (changes, owner) in _streams) {
            if (subject is null || owner == subject) {
                changes.Writer.TryWrite(true);
            }
        }
    }

    internal async ValueTask<EmptyResult> ListenAsync(RequestContext<SubscriptionsListenRequestParams> request, HttpContext http, bool lean,
        CancellationToken cancellationToken) {
        var id = request.JsonRpcRequest.Id;
        var subject = http.User.FindFirst(NetiClaims.Subject)?.Value;
        var granted = !lean && subject is not null && request.Params?.Notifications.ToolsListChanged == true;
        var changes = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });
        if (granted) {
            _streams[changes] = subject!;
        }
        try {
            await SendAsync(request.Server, id, NotificationMethods.SubscriptionsAcknowledgedNotification, new JsonObject {
                ["notifications"] = granted ? new JsonObject { ["toolsListChanged"] = true } : new JsonObject(),
            }, cancellationToken).ConfigureAwait(false);
            if (granted) {
                await StreamAsync(request.Server, id, http, subject!, changes.Reader, cancellationToken).ConfigureAwait(false);
            }
        } finally {
            _streams.TryRemove(changes, out _);
        }
        return new EmptyResult { Meta = new JsonObject { [MetaKeys.SubscriptionId] = IdNode(id) } };
    }

    private async Task StreamAsync(McpServer server, RequestId id, HttpContext http, string subject, ChannelReader<bool> changes,
        CancellationToken cancellationToken) {
        var signIn = http.User.FindFirst(NetiClaims.SignIn)?.Value;
        using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetime.ApplicationStopping);
        var missed = 0;
        try {
            var changed = changes.ReadAsync(ending.Token).AsTask();
            while (true) {
                if (await Task.WhenAny(changed, Task.Delay(_keepAlive, _time, ending.Token)).ConfigureAwait(false) == changed) {
                    await changed.ConfigureAwait(false);
                    await SendAsync(server, id, NotificationMethods.ToolListChangedNotification, [], cancellationToken).ConfigureAwait(false);
                    changed = changes.ReadAsync(ending.Token).AsTask();
                    continue;
                }
                ending.Token.ThrowIfCancellationRequested();
                // A sign-in can look ended for a moment while its tokens are being refreshed.
                missed = signIn is null || await IsCurrentAsync(subject, signIn, ending.Token).ConfigureAwait(false) ? 0 : missed + 1;
                if (missed > 1) {
                    return;
                }
                await http.Response.Body.WriteAsync(KeepAlive, cancellationToken).ConfigureAwait(false);
                await http.Response.Body.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
        } catch (OperationCanceledException) when (ending.IsCancellationRequested) {
        }
    }

    private async ValueTask<bool> IsCurrentAsync(string subject, string signIn, CancellationToken cancellationToken) {
        try {
            return await _signIns.IsCurrentAsync(subject, signIn, cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            LogCheckFailed(_logger, ex);
            return true;
        }
    }

    private static Task SendAsync(McpServer server, RequestId id, string method, JsonObject parameters, CancellationToken cancellationToken) {
        parameters["_meta"] = new JsonObject { [MetaKeys.SubscriptionId] = IdNode(id) };
        return server.SendMessageAsync(new JsonRpcNotification { Method = method, Params = parameters }, cancellationToken);
    }

    private static JsonNode? IdNode(RequestId id) => JsonSerializer.SerializeToNode(id, McpJsonUtilities.DefaultOptions);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not check whether a tool change stream's sign-in still counts; keeping it open")]
    private static partial void LogCheckFailed(ILogger logger, Exception exception);
}
