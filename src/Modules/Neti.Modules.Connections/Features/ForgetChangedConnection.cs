using Neti.Modules.Connections.Contracts;

namespace Neti.Modules.Connections;

/// <summary>Drops this node's cached token when a user connects or disconnects.</summary>
public static class UserConnectionChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(UserConnectionChanged message, UserTokenCache cache) => cache.Forget(message.Subject, message.ServerId);
}
