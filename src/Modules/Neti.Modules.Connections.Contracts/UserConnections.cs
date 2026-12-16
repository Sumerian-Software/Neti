using Neti.Abstractions.Messaging;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections.Contracts;

/// <summary>Whether a user has connected their own account on a backend server.</summary>
public enum ConnectionState {
    /// <summary>The user never connected, or disconnected.</summary>
    NotConnected,

    /// <summary>A usable token is available.</summary>
    Connected,

    /// <summary>The server's authorization server refused the stored grant; the user has to connect again.</summary>
    ReconnectRequired,
}

/// <summary>A user's access to a backend server.</summary>
public sealed record UpstreamAccess(ConnectionState State, string? AccessToken) {
    /// <summary>Not connected.</summary>
    public static UpstreamAccess NotConnected { get; } = new(ConnectionState.NotConnected, null);

    /// <summary>Connected once, but the grant is no longer accepted.</summary>
    public static UpstreamAccess ReconnectRequired { get; } = new(ConnectionState.ReconnectRequired, null);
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

/// <summary>A user connected or disconnected a server; every node drops what it holds for that pair.</summary>
public sealed record UserConnectionChanged(string Subject, Guid ServerId) : IBroadcastMessage;
