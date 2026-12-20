using Neti.Modules.Connections.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>Closes a user's session with a server they connected or disconnected, on every node, and tells their clients their tools changed.</summary>
public static class UserBackendResetHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(UserConnectionChanged message, BackendSessions sessions, ClientSessions clients) {
        await sessions.ForgetAsync(message.Subject, message.ServerId).ConfigureAwait(false);
        await clients.ToolsChangedAsync(message.Subject).ConfigureAwait(false);
    }
}
