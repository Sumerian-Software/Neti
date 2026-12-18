using System.Globalization;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Connections.Contracts;
using Wolverine;

namespace Neti.Modules.Connections;

/// <summary>Removes every backend connection a person has, for offboarding.</summary>
public static class DisconnectPersonHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonDisconnected> Handle(DisconnectPerson command, PersonConnections connections, RegistryServers directory, AuditScope audit,
        IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(connections);
        ArgumentNullException.ThrowIfNull(directory);
        ArgumentNullException.ThrowIfNull(audit);
        var (removed, notRevoked) = await connections.RemoveAllAsync(command.Subject, messaging, cancellationToken).ConfigureAwait(false);
        var servers = await directory.ListAsync(cancellationToken).ConfigureAwait(false);
        var names = notRevoked.Select(id => servers.FirstOrDefault(s => s.Id == id)?.Name ?? id.ToString()).Order(StringComparer.Ordinal).ToList();
        audit.Changed(command.Subject, removed == 0 ? "no connections"
            : string.Create(CultureInfo.InvariantCulture, $"{removed} removed, {removed - names.Count} revoked at the server")
                + (names.Count == 0 ? "" : $"; not revoked at {string.Join(", ", names)}"));
        return new(removed, names);
    }
}

/// <summary>Lists the servers a person has connected an account at.</summary>
public static class ListPersonConnectionsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonConnectionList> Handle(ListPersonConnections query, ConnectionsStore store, RegistryServers directory, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(directory);
        List<Guid> ids;
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            ids = await db.UserTokens.AsNoTracking().Where(t => t.Subject == query.Subject).Select(t => t.ServerId).ToListAsync(cancellationToken).ConfigureAwait(false);
        }
        var servers = await directory.ListAsync(cancellationToken).ConfigureAwait(false);
        return new([.. ids.Select(id => servers.FirstOrDefault(s => s.Id == id)?.Name ?? id.ToString()).Order(StringComparer.Ordinal)]);
    }
}

/// <summary>A person's connections as a whole. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class PersonConnections {
    private readonly ConnectionsStore _store;
    private readonly UpstreamClients _clients;
    private readonly UpstreamTokens _tokens;
    private readonly ISecretProtector _protector;
    private readonly UserTokenCache _cache;

    internal PersonConnections(ConnectionsStore store, UpstreamClients clients, UpstreamTokens tokens, ISecretProtector protector, UserTokenCache cache) =>
        (_store, _clients, _tokens, _protector, _cache) = (store, clients, tokens, protector, cache);

    /// <summary>Deletes every grant the person has and revokes each at its server where supported; returns how many were removed and the servers that weren't revoked.</summary>
    public async Task<(int Removed, IReadOnlyList<Guid> NotRevoked)> RemoveAllAsync(string subject, IMessageBus messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(messaging);
        var (store, clients, tokens, protector, cache) = (_store, _clients, _tokens, _protector, _cache);
        List<UserTokenRecord> grants;
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            grants = await db.UserTokens.Where(t => t.Subject == subject).ToListAsync(cancellationToken).ConfigureAwait(false);
            db.UserTokens.RemoveRange(grants);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        var notRevoked = new List<Guid>();
        foreach (var grant in grants) {
            cache.Forget(subject, grant.ServerId);
            await messaging.PublishAsync(new UserConnectionChanged(subject, grant.ServerId)).ConfigureAwait(false);
            if (grant.RevocationEndpoint is not { } endpoint) {
                notRevoked.Add(grant.ServerId);
                continue;
            }
            try {
                var client = await clients.ForGrantAsync(grant, cancellationToken).ConfigureAwait(false);
                var (token, hint) = grant.RefreshToken is { } refresh
                    ? (protector.Unprotect(refresh, UserConnections.Context("refresh", grant)), "refresh_token")
                    : (protector.Unprotect(grant.AccessToken, UserConnections.Context("access", grant)), "access_token");
                await tokens.RevokeAsync(new Uri(endpoint), client, token, hint, cancellationToken).ConfigureAwait(false);
            } catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or CryptographicException) {
                notRevoked.Add(grant.ServerId);
            }
        }
        return (grants.Count, notRevoked);
    }
}
