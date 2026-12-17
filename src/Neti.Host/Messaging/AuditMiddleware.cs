using System.Diagnostics.CodeAnalysis;
using Neti.Abstractions.Audit;
using Wolverine;

namespace Neti.Host.Messaging;

/// <summary>Writes the audit entry for every <see cref="IAuditedCommand"/> after its handler, inside the handler's transaction.</summary>
[SuppressMessage("Maintainability", "CA1515:Consider making public types internal", Justification = "Wolverine only accepts public middleware.")]
public static class AuditMiddleware {
    /// <summary>Wolverine middleware.</summary>
    public static async Task AfterAsync(IAuditedCommand command, AuditScope audit, IMessageContext messaging) {
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(messaging);
        if (audit.ToEvent(command) is { } entry) {
            await messaging.PublishAsync(new AuditRecorded(entry)).ConfigureAwait(false);
        }
    }
}
