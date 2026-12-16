using Neti.Abstractions.Messaging;

namespace Neti.Modules.Gateway.Contracts;

/// <summary>How a server has answered this node lately. Unknown until something has called it.</summary>
public enum ServerHealthState {
    /// <summary>Nothing has called it on this node yet.</summary>
    Unknown,

    /// <summary>Its last answer was a success.</summary>
    Healthy,

    /// <summary>Its last calls failed.</summary>
    Failing,
}

/// <summary>A server's health as seen by this node.</summary>
public sealed record ServerHealth(
    string Server,
    ServerHealthState State,
    DateTimeOffset? LastSuccessAt,
    DateTimeOffset? LastFailureAt,
    string? LastError,
    int ConsecutiveFailures,
    int OpenSessions,
    string Node);

/// <summary>Reads backend health on this node.</summary>
public interface IServerHealth {
    /// <summary>Every server something has called on this node, by name.</summary>
    IReadOnlyDictionary<string, ServerHealth> Snapshot();
}

/// <summary>Close every node's connections to a server so the next call opens fresh ones.</summary>
public sealed record ReconnectServer(string Server, string Actor) : IBroadcastMessage;
