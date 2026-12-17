using Neti.Modules.Connections.Contracts;

namespace Neti.Modules.Connections;

/// <summary>Answers the gateway's questions about people's connections to servers.</summary>
public static class ConnectionsQueryHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<UpstreamAccess> Handle(GetUpstreamAccess query, IUserConnections connections, CancellationToken cancellationToken) =>
        await connections.GetAccessAsync(query.Subject, query.Server, query.Rejected, cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static ConnectLink Handle(GetConnectLink query, IUserConnections connections) => new(connections.ConnectUrl(query.Server));
}
