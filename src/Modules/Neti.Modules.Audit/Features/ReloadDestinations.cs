using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

/// <summary>Restarts this node's senders after a destination changed on any node.</summary>
public static class AuditDestinationsChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(AuditDestinationsChanged message, AuditDestinationSupervisor supervisor) => supervisor.Reload();
}
