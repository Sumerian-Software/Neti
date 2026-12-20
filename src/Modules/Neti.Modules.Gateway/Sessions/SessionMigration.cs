using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using ModelContextProtocol;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Protocol;
using Neti.Abstractions.Security;

namespace Neti.Modules.Gateway;

/// <summary>Lets a client session continue on another node, for the same user only.</summary>
#pragma warning disable MCP9006
internal sealed class SessionMigration(IDistributedCache cache, TimeSpan lifetime) : ISessionMigrationHandler {
    public async ValueTask OnSessionInitializedAsync(
        HttpContext context, string sessionId, InitializeRequestParams initializeParams, CancellationToken cancellationToken) {
        if (Subject(context) is not { } subject) {
            return;
        }
        var record = new SessionRecord(subject, JsonSerializer.SerializeToElement(initializeParams, Init));
        await cache.SetAsync(Key(sessionId), JsonSerializer.SerializeToUtf8Bytes(record, GatewayJsonContext.Default.SessionRecord),
            new DistributedCacheEntryOptions { SlidingExpiration = lifetime }, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<InitializeRequestParams?> AllowSessionMigrationAsync(HttpContext context, string sessionId, CancellationToken cancellationToken) {
        var bytes = await cache.GetAsync(Key(sessionId), cancellationToken).ConfigureAwait(false);
        if (bytes is null || Subject(context) is not { } subject
            || JsonSerializer.Deserialize(bytes, GatewayJsonContext.Default.SessionRecord) is not { } record || record.Subject != subject) {
            return null;
        }
        return record.Initialize.Deserialize(Init);
    }

    private static System.Text.Json.Serialization.Metadata.JsonTypeInfo<InitializeRequestParams> Init =>
        McpJsonUtilities.DefaultOptions.GetTypeInfo<InitializeRequestParams>();

    private static string Key(string sessionId) => "mcp-session:" + sessionId;

    private static string? Subject(HttpContext context) => context.User.FindFirst(NetiClaims.Subject)?.Value;
}

#pragma warning restore MCP9006

internal sealed record SessionRecord(string Subject, JsonElement Initialize);

[System.Text.Json.Serialization.JsonSerializable(typeof(SessionRecord))]
internal sealed partial class GatewayJsonContext : System.Text.Json.Serialization.JsonSerializerContext;
