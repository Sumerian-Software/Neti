using Neti.Modules.Gateway.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>Closes this node's connections to a server; the node that took the request also audits it.</summary>
public static class ReconnectServerHandler {
    /// <summary>Wolverine handler.</summary>
    public static Task Handle(ReconnectServer message, BackendSessions sessions, CancellationToken cancellationToken) =>
        sessions.ReconnectAsync(message.Server, cancellationToken);
}
