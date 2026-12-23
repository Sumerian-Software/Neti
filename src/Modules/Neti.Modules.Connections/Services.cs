using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections;

/// <summary>Neti's own tokens for backend servers it signs in to with a client id and secret.</summary>
public interface IServerTokens {
    /// <summary>The server's token, requested again when it is about to expire or when the server refused <paramref name="rejected"/>.</summary>
    ValueTask<ServerAccess> GetAccessAsync(McpServerInfo server, string? rejected, CancellationToken cancellationToken);
}

/// <summary>Users' own tokens for backend servers that use per-user OAuth.</summary>
public interface IUserConnections {
    /// <summary>
    /// The user's access token for the server, refreshed when it is about to expire or when the server refused
    /// <paramref name="rejected"/>. Throws when the authorization server cannot be reached.
    /// </summary>
    ValueTask<UpstreamAccess> GetAccessAsync(string subject, McpServerInfo server, string? rejected, CancellationToken cancellationToken);

    /// <summary>Where a person opens a browser to connect their account on the server.</summary>
    Uri ConnectUrl(McpServerInfo server);
}
