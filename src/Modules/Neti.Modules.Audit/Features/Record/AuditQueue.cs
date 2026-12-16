using System.Threading.Channels;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;

namespace Neti.Modules.Audit;

internal sealed class AuditQueue : IAuditWriter {
    private readonly Channel<AuditEvent> _channel;
    private readonly AuditMetrics _metrics;

    public AuditQueue(IOptions<AuditOptions> options, AuditMetrics metrics) {
        _metrics = metrics;
        _channel = Channel.CreateBounded<AuditEvent>(new BoundedChannelOptions(options.Value.QueueCapacity) {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false,
        });
    }

    public ChannelReader<AuditEvent> Reader => _channel.Reader;

    public ValueTask WriteAsync(AuditEvent auditEvent, CancellationToken cancellationToken = default) {
        ArgumentNullException.ThrowIfNull(auditEvent);
        if (_channel.Writer.TryWrite(auditEvent)) {
            _metrics.Queued();
            return ValueTask.CompletedTask;
        }
        return WriteSlowAsync(auditEvent, cancellationToken);
    }

    public void Complete() => _channel.Writer.TryComplete();

    private async ValueTask WriteSlowAsync(AuditEvent auditEvent, CancellationToken cancellationToken) {
        _metrics.Backpressured();
        try {
            await _channel.Writer.WriteAsync(auditEvent, cancellationToken).ConfigureAwait(false);
            _metrics.Queued();
        } catch (ChannelClosedException) {
            _metrics.Lost(1);
        }
    }
}
