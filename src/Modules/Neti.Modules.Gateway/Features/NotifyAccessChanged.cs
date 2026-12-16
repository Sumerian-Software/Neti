using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>Tells this node's clients their tools changed after access rules changed.</summary>
public static class AccessChangedNotifyHandler {
    /// <summary>Wolverine handler.</summary>
    public static Task Handle(AccessChanged message, ClientSessions clients) => clients.ToolsChangedAsync(null);
}
