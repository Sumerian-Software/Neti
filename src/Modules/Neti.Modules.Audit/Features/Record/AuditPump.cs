using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;

namespace Neti.Modules.Audit;

internal sealed partial class AuditPump(
    AuditQueue queue,
    IAuditSink sink,
    AuditMetrics metrics,
    IOptions<AuditOptions> options,
    ILogger<AuditPump> logger) : BackgroundService {
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromSeconds(30);
    private readonly int _batchSize = options.Value.BatchSize;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        var batch = new List<AuditEvent>(_batchSize);
        try {
            while (await queue.Reader.WaitToReadAsync(stoppingToken).ConfigureAwait(false)) {
                Fill(batch);
                await FlushAsync(batch, stoppingToken).ConfigureAwait(false);
            }
        } catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken) {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        queue.Complete();

        var batch = new List<AuditEvent>(_batchSize);
        while (Fill(batch) > 0) {
            try {
                await sink.WriteBatchAsync(batch, cancellationToken).ConfigureAwait(false);
                metrics.Written(batch.Count);
            } catch (Exception ex) {
                metrics.Lost(batch.Count);
                LogShutdownLoss(logger, ex, batch.Count);
            }
            batch.Clear();
        }
    }

    private int Fill(List<AuditEvent> batch) {
        while (batch.Count < _batchSize && queue.Reader.TryRead(out var next)) {
            batch.Add(next);
        }
        return batch.Count;
    }

    private async Task FlushAsync(List<AuditEvent> batch, CancellationToken stoppingToken) {
        var delay = TimeSpan.FromMilliseconds(200);
        while (true) {
            try {
                await sink.WriteBatchAsync(batch, stoppingToken).ConfigureAwait(false);
                metrics.Written(batch.Count);
                batch.Clear();
                return;
            } catch (Exception ex) when (ex is not OperationCanceledException) {
                metrics.SinkFailed();
                LogSinkFailure(logger, ex, batch.Count, delay);
                await Task.Delay(delay, stoppingToken).ConfigureAwait(false);
                delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, MaxRetryDelay.Ticks));
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Audit sink failed for {Count} events; retrying in {Delay}")]
    private static partial void LogSinkFailure(ILogger logger, Exception ex, int count, TimeSpan delay);

    [LoggerMessage(Level = LogLevel.Critical, Message = "Audit sink failed at shutdown; {Count} events were not written")]
    private static partial void LogShutdownLoss(ILogger logger, Exception ex, int count);
}
