using Neti.Abstractions.Audit;

namespace Neti.Modules.Audit;

/// <summary>Stores audit events in batches, in the order they were published; a failed batch is retried by Wolverine.</summary>
public static class AuditRecordedHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(AuditRecorded[] batch, AuditBatchWriter writer, Wolverine.IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(batch);
        ArgumentNullException.ThrowIfNull(messaging);
        await writer.WriteAsync([.. batch.Select(b => b.Event)], cancellationToken).ConfigureAwait(false);
        await messaging.PublishAsync(new Neti.Modules.Audit.Contracts.AuditAppended(batch.Length)).ConfigureAwait(false);
    }
}

/// <summary>Writes a batch to the audit sink. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class AuditBatchWriter {
    private readonly IAuditSink _sink;
    private readonly AuditMetrics _metrics;

    internal AuditBatchWriter(IAuditSink sink, AuditMetrics metrics) {
        _sink = sink;
        _metrics = metrics;
    }

    internal async Task WriteAsync(IReadOnlyList<AuditEvent> events, CancellationToken cancellationToken) {
        try {
            await _sink.WriteBatchAsync(events, cancellationToken).ConfigureAwait(false);
            _metrics.Written(events.Count);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            _metrics.SinkFailed();
            throw;
        }
    }
}
