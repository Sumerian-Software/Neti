using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>Reloads this node's backends when the registry changes.</summary>
public static class McpServersChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(McpServersChanged message, BackendSessions sessions) => sessions.Invalidate();
}
