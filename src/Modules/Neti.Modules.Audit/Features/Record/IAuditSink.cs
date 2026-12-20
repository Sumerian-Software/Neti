using Neti.Abstractions.Audit;

namespace Neti.Modules.Audit;

/// <summary>Durable destination for audit batches. Throwing makes the pump retry the batch.</summary>
internal interface IAuditSink {
    ValueTask WriteBatchAsync(IReadOnlyList<AuditEvent> batch, CancellationToken cancellationToken);
}
