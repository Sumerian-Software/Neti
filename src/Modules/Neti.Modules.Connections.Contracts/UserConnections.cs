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

/// <summary>A user connected or disconnected a server; every node drops what it holds for that pair.</summary>
public sealed record UserConnectionChanged(string Subject, Guid ServerId) : IBroadcastMessage;

/// <summary>
/// The access token to send a server on a person's behalf. <c>Rejected</c> is a token the server just refused, so a fresh
/// one is fetched. Replies <see cref="UpstreamAccess"/>.
/// </summary>
public sealed record GetUpstreamAccess(string Subject, McpServerInfo Server, string? Rejected);

/// <summary>Where a person connects their own account to a server. Replies <see cref="ConnectLink"/>.</summary>
public sealed record GetConnectLink(McpServerInfo Server);

/// <summary>Where a person connects their account to a server.</summary>
public sealed record ConnectLink(Uri Url);
