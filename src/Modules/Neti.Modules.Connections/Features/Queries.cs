using Neti.Modules.Connections.Contracts;

namespace Neti.Modules.Connections;

/// <summary>Answers the gateway's questions about people's connections to servers.</summary>
public static class ConnectionsQueryHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<UpstreamAccess> Handle(GetUpstreamAccess query, IUserConnections connections, RegistryServers servers,
        CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(connections);
        ArgumentNullException.ThrowIfNull(servers);
        var server = await servers.GetAsync(query.ServerId, cancellationToken).ConfigureAwait(false);
        return await connections.GetAccessAsync(query.Subject, server, query.Rejected, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Wolverine handler.</summary>
    public static async Task<ConnectLink> Handle(GetConnectLink query, IUserConnections connections, RegistryServers servers, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(connections);
        ArgumentNullException.ThrowIfNull(servers);
        return new(connections.ConnectUrl(await servers.GetAsync(query.ServerId, cancellationToken).ConfigureAwait(false)));
    }
}
