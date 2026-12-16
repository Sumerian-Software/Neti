using Neti.Modules.Connections.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>Closes a user's session with a server they connected or disconnected, on every node.</summary>
public static class UserBackendResetHandler {
    /// <summary>Wolverine handler.</summary>
    public static ValueTask Handle(UserConnectionChanged message, BackendSessions sessions) => sessions.ForgetAsync(message.Subject, message.ServerId);
}
