using Neti.Abstractions.Audit;
using Wolverine.Runtime;

namespace Neti.Host.Messaging;

/// <summary>Publishes audit events to the Audit module through Wolverine's durable local queue.</summary>
internal sealed class AuditPublisher(IWolverineRuntime runtime) : IAuditWriter {
    public async ValueTask WriteAsync(AuditEvent auditEvent, CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(auditEvent);
        await new Wolverine.Runtime.MessageBus(runtime).PublishAsync(new AuditRecorded(auditEvent)).ConfigureAwait(false);
    }
}
