using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Neti.Modules.Audit;

/// <summary>
/// Ships one exporter's events. Across nodes exactly one worker per exporter holds its lease; it advances the checkpoint
/// only after the destination accepted a batch, so delivery is at least once.
/// </summary>
/// <remarks>
/// Events are read in id order. Ids are handed out when a node starts inserting, so a node that commits a little later
/// leaves a gap that fills in shortly; the worker stops at a gap and waits up to <see cref="GapWait"/> for it before
/// treating it as a rolled-back insert, which keeps every event exported exactly once and in order.
/// </remarks>
internal sealed partial class AuditExportWorker(
    AuditExportOptions options,
    Func<IAuditExporter> createExporter,
    AuditExportStore store,
    AuditMetrics metrics,
    TimeProvider time,
    ILogger<AuditExportWorker> logger) : BackgroundService {
    private static readonly TimeSpan LeaderRetry = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan GapWait = TimeSpan.FromSeconds(60);
    private readonly string _node = $"{Environment.MachineName}/{Environment.ProcessId}";

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        var backoff = TimeSpan.FromSeconds(1);
        while (!stoppingToken.IsCancellationRequested) {
            try {
                var exporter = createExporter();
                await using (exporter.ConfigureAwait(false)) {
                    if (await store.TryLeadAsync(options.Name, _node, exporter.Destination, options.ExportExisting, stoppingToken).ConfigureAwait(false)
                        is not { } position) {
                        await Task.Delay(LeaderRetry, stoppingToken).ConfigureAwait(false);
                        continue;
                    }
                    LogLeading(logger, options.Name, exporter.Destination);
                    backoff = TimeSpan.FromSeconds(1);
                    try {
                        await PumpAsync(exporter, position, stoppingToken).ConfigureAwait(false);
                    } finally {
                        if (stoppingToken.IsCancellationRequested) {
                            await store.ReleaseAsync(options.Name, _node, CancellationToken.None).ConfigureAwait(false);
                        }
                    }
                }
            } catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
                return;
            } catch (Exception ex) when (ex is not OperationCanceledException) {
                LogDatabaseFailure(logger, ex, options.Name, backoff);
                await Task.Delay(backoff, stoppingToken).ConfigureAwait(false);
                backoff = Next(backoff);
            }
        }
    }

    private async Task PumpAsync(IAuditExporter exporter, long position, CancellationToken ct) {
        var backoff = TimeSpan.FromSeconds(1);
        var gaps = new Dictionary<long, DateTimeOffset>();
        while (!ct.IsCancellationRequested) {
            var read = await store.ReadAfterAsync(position, options.BatchSize, ct).ConfigureAwait(false);
            var batch = Contiguous(read, position, gaps);
            if (batch.Count == 0) {
                if (!await store.RenewAsync(options.Name, _node, ct).ConfigureAwait(false)) {
                    return;
                }
                await Task.Delay(options.PollInterval, ct).ConfigureAwait(false);
                continue;
            }
            string? warning;
            try {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(SendTimeout);
                warning = await exporter.SendAsync(batch, timeout.Token).ConfigureAwait(false);
            } catch (Exception ex) when (!ct.IsCancellationRequested) {
                metrics.ExportFailed(options.Name);
                LogSendFailure(logger, ex, options.Name, batch.Count, backoff);
                await store.RecordFailureAsync(options.Name, _node, $"{ex.GetType().Name}: {ex.Message}", ct).ConfigureAwait(false);
                await Task.Delay(backoff, ct).ConfigureAwait(false);
                backoff = Next(backoff);
                continue;
            }
            if (warning is not null) {
                LogWarning(logger, options.Name, warning);
            }
            if (!await store.AdvanceAsync(options.Name, _node, batch[^1].Id, batch.Count, warning, ct).ConfigureAwait(false)) {
                return;
            }
            position = batch[^1].Id;
            metrics.Exported(options.Name, batch.Count);
            backoff = TimeSpan.FromSeconds(1);
        }
    }

    // The unbroken run of ids after the checkpoint; a gap older than GapWait is a rolled-back insert and is skipped.
    private List<ExportedAuditEvent> Contiguous(List<ExportedAuditEvent> read, long position, Dictionary<long, DateTimeOffset> gaps) {
        var now = time.GetUtcNow();
        var taken = new List<ExportedAuditEvent>(read.Count);
        var expected = position + 1;
        foreach (var e in read) {
            if (e.Id != expected && position != 0) {
                if (!gaps.TryGetValue(expected, out var since)) {
                    gaps[expected] = now;
                    break;
                }
                if (now - since < GapWait) {
                    break;
                }
                gaps.Remove(expected);
            }
            taken.Add(e);
            expected = e.Id + 1;
            position = e.Id;
        }
        return taken;
    }

    private static TimeSpan Next(TimeSpan backoff) => TimeSpan.FromTicks(Math.Min(backoff.Ticks * 2, MaxBackoff.Ticks));

    [LoggerMessage(Level = LogLevel.Information, Message = "Audit export {Exporter} is exporting from this node to {Destination}")]
    private static partial void LogLeading(ILogger logger, string exporter, string destination);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Audit export {Exporter} could not send {Count} events; retrying in {Delay}")]
    private static partial void LogSendFailure(ILogger logger, Exception ex, string exporter, int count, TimeSpan delay);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Audit export {Exporter}: {Warning}")]
    private static partial void LogWarning(ILogger logger, string exporter, string warning);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Audit export {Exporter} lost its database connection; retrying in {Delay}")]
    private static partial void LogDatabaseFailure(ILogger logger, Exception ex, string exporter, TimeSpan delay);
}
