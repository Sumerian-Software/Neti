using Microsoft.EntityFrameworkCore;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections;

/// <summary>Drops this node's cached token when a user connects or disconnects.</summary>
public static class UserConnectionChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(UserConnectionChanged message, UserTokenCache cache) => cache.Forget(message.Subject, message.ServerId);
}

/// <summary>
/// Removes grants and registrations of servers that were deleted, no longer use per-user OAuth, or moved to another
/// URL. Runs on every node; the deletes are idempotent.
/// </summary>
public static class ConnectionsCleanupHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(
        McpServersChanged message, IMcpServerDirectory directory, ConnectionsStore store, UserTokenCache cache,
        CancellationToken cancellationToken) {
        var servers = (await directory.ListAsync(cancellationToken).ConfigureAwait(false))
            .Where(s => s.Auth.Mode == McpAuthMode.OAuth)
            .ToDictionary(s => s.Id, s => s.Url.ToString());
        var ids = servers.Keys.ToList();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            await db.Registrations.Where(r => !ids.Contains(r.ServerId)).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await db.UserTokens.Where(t => !ids.Contains(t.ServerId)).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            foreach (var (id, url) in servers) {
                await db.UserTokens.Where(t => t.ServerId == id && t.ServerUrl != url).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        cache.ForgetServers(id => !servers.ContainsKey(id));
    }
}
