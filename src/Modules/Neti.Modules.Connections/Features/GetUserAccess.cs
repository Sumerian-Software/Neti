using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections;

/// <summary>Decrypted access tokens this node holds. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class UserTokenCache {
    private readonly ConcurrentDictionary<(string Subject, Guid ServerId), Entry> _entries = new();

    internal UserTokenCache() {
    }

    internal bool TryGet(string subject, Guid serverId, out Entry entry) => _entries.TryGetValue((subject, serverId), out entry!);

    internal void Set(string subject, Guid serverId, Entry entry) => _entries[(subject, serverId)] = entry;

    internal void Forget(string subject, Guid serverId) => _entries.TryRemove((subject, serverId), out _);

    internal void ForgetServers(Func<Guid, bool> predicate) {
        foreach (var key in _entries.Keys.Where(k => predicate(k.ServerId))) {
            _entries.TryRemove(key, out _);
        }
    }

    /// <summary>CachedAt bounds how long a node may keep using a token after another node disconnected it.</summary>
    internal sealed record Entry(string AccessToken, DateTimeOffset? ExpiresAt, Uri ServerUrl, DateTimeOffset CachedAt);
}

internal sealed partial class UserConnections(
    ConnectionsStore store, UserTokenCache cache, UpstreamClients clients, UpstreamTokens tokens, ISecretProtector protector,
    ConnectionUrls urls, IAuditWriter audit, IOptions<ConnectionsOptions> options, TimeProvider time, ILogger<UserConnections> logger)
    : IUserConnections {
    private static readonly TimeSpan MaxCacheAge = TimeSpan.FromMinutes(5);

    public Uri ConnectUrl(McpServerInfo server) => urls.Connect(server.Name);

    public async ValueTask<UpstreamAccess> GetAccessAsync(string subject, McpServerInfo server, string? rejected, CancellationToken cancellationToken) {
        if (cache.TryGet(subject, server.Id, out var entry)) {
            if (entry.ServerUrl == server.Url && entry.AccessToken != rejected && Fresh(entry.ExpiresAt)
                && time.GetUtcNow() - entry.CachedAt < MaxCacheAge) {
                return new UpstreamAccess(ConnectionState.Connected, entry.AccessToken);
            }
            cache.Forget(subject, server.Id);
        }
        if (!protector.IsAvailable) {
            return UpstreamAccess.NotConnected;
        }

        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var grant = await db.UserTokens.AsNoTracking()
                .FirstOrDefaultAsync(t => t.Subject == subject && t.ServerId == server.Id, cancellationToken).ConfigureAwait(false);
            if (Usable(grant, server, rejected) is { } access) {
                return access;
            }
        }
        return await RefreshAsync(subject, server, rejected).ConfigureAwait(false);
    }

    /// <summary>
    /// Holding the grant's refresh lease, so nodes never spend the same refresh token twice; a node that doesn't get the
    /// lease waits for the token the holder stores. Not cancellable: a rotated refresh token the authorization server
    /// issued has to be stored, or the grant is lost.
    /// </summary>
    private async Task<UpstreamAccess> RefreshAsync(string subject, McpServerInfo server, string? rejected) {
        var ct = CancellationToken.None;
        var waitUntil = time.GetUtcNow() + LeaseWait;
        while (true) {
            var db = await store.OpenAsync(ct).ConfigureAwait(false);
            await using (db.ConfigureAwait(false)) {
                var grant = await db.UserTokens.AsNoTracking().FirstOrDefaultAsync(t => t.Subject == subject && t.ServerId == server.Id, ct)
                    .ConfigureAwait(false);
                if (Usable(grant, server, rejected) is { } access) {
                    return access;
                }
                var now = time.GetUtcNow();
                var leaseUntil = now + RefreshLease;
                var claimed = await db.UserTokens
                    .Where(t => t.Subject == subject && t.ServerId == server.Id && (t.RefreshingUntil == null || t.RefreshingUntil < now))
                    .ExecuteUpdateAsync(u => u.SetProperty(t => t.RefreshingUntil, leaseUntil), ct).ConfigureAwait(false);
                if (claimed == 1) {
                    try {
                        return await RefreshHoldingLeaseAsync(db, subject, server, rejected, ct).ConfigureAwait(false);
                    } finally {
                        await db.UserTokens.Where(t => t.Subject == subject && t.ServerId == server.Id)
                            .ExecuteUpdateAsync(u => u.SetProperty(t => t.RefreshingUntil, (DateTimeOffset?)null), ct).ConfigureAwait(false);
                    }
                }
            }
            if (time.GetUtcNow() > waitUntil) {
                throw new TimeoutException("Another node is still refreshing this connection.");
            }
            await Task.Delay(TimeSpan.FromMilliseconds(250), ct).ConfigureAwait(false);
            rejected = null;
        }
    }

    private async Task<UpstreamAccess> RefreshHoldingLeaseAsync(ConnectionsDbContext db, string subject, McpServerInfo server, string? rejected,
        CancellationToken ct) {
        var grant = await db.UserTokens.FirstOrDefaultAsync(t => t.Subject == subject && t.ServerId == server.Id, ct).ConfigureAwait(false);
        if (Usable(grant, server, rejected) is { } access) {
            return access;
        }
        var refreshToken = grant!.RefreshToken is null ? null : protector.Unprotect(grant.RefreshToken, Context("refresh", grant));
        if (refreshToken is null) {
            await MarkReconnectAsync(db, grant, server, "no refresh token", ct).ConfigureAwait(false);
            return UpstreamAccess.ReconnectRequired;
        }

        var client = await clients.ForGrantAsync(grant, ct).ConfigureAwait(false);
        UpstreamTokenResponse response;
        try {
            response = await tokens.RequestAsync(new Uri(grant.TokenEndpoint), client, new Dictionary<string, string> {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = refreshToken,
                ["resource"] = grant.Resource,
            }, ct).ConfigureAwait(false);
        } catch (UpstreamTokenException ex) when (ex.GrantRefused) {
            if (ex.Error == "invalid_client" && grant.ClientKind == ClientKinds.Registered) {
                await db.Registrations.Where(r => r.ServerId == grant.ServerId && r.Issuer == grant.Issuer)
                    .ExecuteDeleteAsync(ct).ConfigureAwait(false);
            }
            await MarkReconnectAsync(db, grant, server, ex.Message, ct).ConfigureAwait(false);
            return UpstreamAccess.ReconnectRequired;
        }

        Apply(grant, response, time.GetUtcNow());
        grant.RefreshedAt = time.GetUtcNow();
        grant.LastError = null;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        LogRefreshed(logger, server.Name, subject);
        cache.Set(subject, server.Id, new UserTokenCache.Entry(response.AccessToken, grant.ExpiresAt, server.Url, time.GetUtcNow()));
        return new UpstreamAccess(ConnectionState.Connected, response.AccessToken);
    }

    private static readonly TimeSpan RefreshLease = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan LeaseWait = TimeSpan.FromSeconds(10);

    /// <summary>The grant's access, or null when it has to be refreshed.</summary>
    private UpstreamAccess? Usable(UserTokenRecord? grant, McpServerInfo server, string? rejected) {
        if (grant is null || grant.ServerUrl != server.Url.ToString()) {
            return UpstreamAccess.NotConnected;
        }
        if (grant.State == TokenStates.Reconnect || !MadeWithCurrentClient(grant, server)) {
            return UpstreamAccess.ReconnectRequired;
        }
        var accessToken = protector.Unprotect(grant.AccessToken, Context("access", grant));
        if (accessToken == rejected || !Fresh(grant.ExpiresAt)) {
            return null;
        }
        cache.Set(grant.Subject, server.Id, new UserTokenCache.Entry(accessToken, grant.ExpiresAt, server.Url, time.GetUtcNow()));
        return new UpstreamAccess(ConnectionState.Connected, accessToken);
    }

    /// <summary>A grant made with another client or authorization server than the server is now set up for cannot be used.</summary>
    private static bool MadeWithCurrentClient(UserTokenRecord grant, McpServerInfo server) =>
        (server.Auth.Issuer is null || grant.Issuer == server.Auth.Issuer)
        && (server.Auth.ClientId is { } configured
            ? grant.ClientKind == ClientKinds.Configured && grant.ClientId == configured
            : grant.ClientKind != ClientKinds.Configured);

    /// <summary>Stores tokens from a token response; a response without a refresh token keeps the current one.</summary>
    internal void Apply(UserTokenRecord grant, UpstreamTokenResponse response, DateTimeOffset now) {
        grant.AccessToken = protector.Protect(response.AccessToken, Context("access", grant));
        if (response.RefreshToken is not null) {
            grant.RefreshToken = protector.Protect(response.RefreshToken, Context("refresh", grant));
        }
        grant.ExpiresAt = response.ExpiresIn is { } expiresIn ? now + expiresIn : null;
        grant.Scope = response.Scope ?? grant.Scope;
        grant.State = TokenStates.Connected;
    }

    internal static string Context(string kind, UserTokenRecord grant) => $"connections.{kind}:{grant.ServerId:N}:{grant.Subject}";

    private bool Fresh(DateTimeOffset? expiresAt) => expiresAt is null || expiresAt.Value - options.Value.RefreshAhead > time.GetUtcNow();

    private async Task MarkReconnectAsync(ConnectionsDbContext db, UserTokenRecord grant, McpServerInfo server, string reason, CancellationToken ct) {
        grant.State = TokenStates.Reconnect;
        grant.LastError = reason.Length > 500 ? reason[..500] : reason;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        cache.Forget(grant.Subject, server.Id);
        await audit.WriteAsync(new AuditEvent {
            Action = "connections.refresh.failed",
            Outcome = AuditOutcome.Failure,
            Actor = grant.Subject,
            ActorName = grant.UserName,
            Target = server.Name,
            Reason = grant.LastError,
        }, ct).ConfigureAwait(false);
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "Refreshed the {Server} token of {Subject}")]
    private static partial void LogRefreshed(ILogger logger, string server, string subject);
}
