using Neti.Abstractions.Audit;
using Neti.Abstractions.Messaging;
using Neti.Abstractions.Security;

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
public sealed record GetUpstreamAccess(string Subject, Guid ServerId, string? Rejected);

/// <summary>
/// The access token Neti signs in to a server with as an application. <c>Version</c> is the server's as the caller knows it;
/// <c>Rejected</c> is a token the server just refused. Replies <see cref="ServerAccess"/>.
/// </summary>
public sealed record GetServerAccess(Guid ServerId, uint Version, string? Rejected);

/// <summary>The token, or why there is none.</summary>
public sealed record ServerAccess(string? AccessToken, string? Error);

/// <summary>Where a person connects their own account to a server. Replies <see cref="ConnectLink"/>.</summary>
public sealed record GetConnectLink(Guid ServerId);

/// <summary>Where a person connects their account to a server.</summary>
public sealed record ConnectLink(Uri Url);

/// <summary>
/// Disconnects every account a person connected at backend servers, revoking each grant at its server where supported.
/// Replies <see cref="PersonDisconnected"/>.
/// </summary>
public sealed record DisconnectPerson(string Subject, string ActorSubject, string? ActorName) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "connections.person_disconnected";

    IAuditActor? IAuditedCommand.AuditActor => new ChangeActor(ActorSubject, ActorName);

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>How many connections were removed, and the servers that couldn't revoke theirs.</summary>
public sealed record PersonDisconnected(int Count, IReadOnlyList<string> NotRevokedAt);

/// <summary>The servers a person has connected an account at. Replies <see cref="PersonConnectionList"/>.</summary>
public sealed record ListPersonConnections(string Subject);

/// <summary>Server names, alphabetical.</summary>
public sealed record PersonConnectionList(IReadOnlyList<string> Servers);
