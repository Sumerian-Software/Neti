using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>Reloads this node's backends when the registry changes and tells its clients their tools changed.</summary>
public static class McpServersChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static Task Handle(McpServersChanged message, BackendSessions sessions, ClientSessions clients) {
        sessions.Invalidate();
        return clients.ToolsChangedAsync(null);
    }
}
