namespace Neti.Abstractions.Audit;

/// <summary>Queues audit events for durable write. Applies backpressure rather than dropping events.</summary>
public interface IAuditWriter {
    /// <summary>Queues one event. Completes synchronously unless the queue is full.</summary>
    ValueTask WriteAsync(AuditEvent auditEvent, CancellationToken cancellationToken = default);
}
