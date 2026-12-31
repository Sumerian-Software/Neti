using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Writes queued detections in batches, flushes scan counts, and deletes detections past retention.</summary>
internal sealed partial class DetectionWriter(
    DetectionQueue queue, ScanStats stats, PromptSecurityStore store, TimeProvider time, IOptions<PromptSecurityOptions> options,
    Wolverine.Runtime.IWolverineRuntime runtime, ILogger<DetectionWriter> logger) : BackgroundService {
    private const int BatchSize = 200;
    private static readonly TimeSpan Tick = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan CountFlushInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan PurgeInterval = TimeSpan.FromHours(1);
    private DateTimeOffset _lastCountFlush;
    private DateTimeOffset _lastPurge;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        _lastCountFlush = _lastPurge = time.GetUtcNow();
        var batch = new List<DetectionRecord>(BatchSize);
        while (!stoppingToken.IsCancellationRequested) {
            try {
                using (var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken)) {
                    wait.CancelAfter(Tick);
                    try {
                        await queue.Reader.WaitToReadAsync(wait.Token).ConfigureAwait(false);
                    } catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested) {
                    }
                }
                while (batch.Count < BatchSize && queue.Reader.TryRead(out var next)) {
                    batch.Add(next);
                }
                if (batch.Count > 0) {
                    await WriteAsync(batch, stoppingToken).ConfigureAwait(false);
                    batch.Clear();
                }
                var now = time.GetUtcNow();
                if (now - _lastCountFlush >= CountFlushInterval) {
                    _lastCountFlush = now;
                    await FlushCountsAsync(now, stoppingToken).ConfigureAwait(false);
                }
                if (now - _lastPurge >= PurgeInterval) {
                    _lastPurge = now;
                    await PurgeAsync(now, stoppingToken).ConfigureAwait(false);
                }
            } catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
                break;
            } catch (Exception ex) when (ex is DbUpdateException or InvalidOperationException or Npgsql.NpgsqlException or TimeoutException) {
                LogWriteFailed(logger, ex, batch.Count);
                await Task.Delay(Tick, stoppingToken).ConfigureAwait(false);
            }
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken) {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        queue.Complete();
        var rest = new List<DetectionRecord>();
        while (queue.Reader.TryRead(out var next)) {
            rest.Add(next);
        }
        try {
            if (rest.Count > 0) {
                await WriteAsync(rest, cancellationToken).ConfigureAwait(false);
            }
            await FlushCountsAsync(time.GetUtcNow(), cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is DbUpdateException or InvalidOperationException or Npgsql.NpgsqlException or OperationCanceledException) {
            LogShutdownLoss(logger, ex, rest.Count);
        }
    }

    private async Task WriteAsync(List<DetectionRecord> batch, CancellationToken ct) {
        var db = await store.OpenAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            db.Detections.AddRange(batch);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }
        await new Wolverine.Runtime.MessageBus(runtime).PublishAsync(new Neti.Modules.PromptSecurity.Contracts.DetectionsChanged()).ConfigureAwait(false);
        var blocked = batch.Where(d => d is { Outcome: ScanAction.Block, RuleAction: ScanAction.Block }).Select(Blocked).ToList();
        if (blocked.Count > 0) {
            await new Wolverine.Runtime.MessageBus(runtime).PublishAsync(new DetectionsBlocked(blocked)).ConfigureAwait(false);
        }
    }

    private static BlockedDetection Blocked(DetectionRecord d) => new(
        d.Id, d.At, d.Subject, d.UserName, d.ClientName, d.ServerName, d.Tool, d.Point, d.RuleName ?? d.RuleId, d.Severity,
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{d.RuleId}|{d.ServerId:N}|{d.Match}"))));

    private async Task FlushCountsAsync(DateTimeOffset now, CancellationToken ct) {
        var count = stats.TakeUnflushed();
        if (count == 0) {
            return;
        }
        try {
            var day = DateOnly.FromDateTime(now.UtcDateTime);
            var db = await store.OpenAsync(ct).ConfigureAwait(false);
            await using (db.ConfigureAwait(false)) {
                var added = await db.ScanCounts.Where(c => c.Day == day)
                    .ExecuteUpdateAsync(u => u.SetProperty(c => c.Scanned, c => c.Scanned + count), ct).ConfigureAwait(false);
                if (added == 0) {
                    db.ScanCounts.Add(new ScanCountRecord { Day = day, Scanned = count });
                    try {
                        await db.SaveChangesAsync(ct).ConfigureAwait(false);
                    } catch (DbUpdateException) {
                        db.ChangeTracker.Clear();
                        await db.ScanCounts.Where(c => c.Day == day)
                            .ExecuteUpdateAsync(u => u.SetProperty(c => c.Scanned, c => c.Scanned + count), ct).ConfigureAwait(false);
                    }
                }
            }
        } catch {
            stats.Return(count);
            throw;
        }
    }

    private async Task PurgeAsync(DateTimeOffset now, CancellationToken ct) {
        var cutoff = now - options.Value.DetectionRetention;
        var db = await store.OpenAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            await db.Detections.Where(d => d.At < cutoff).ExecuteDeleteAsync(ct).ConfigureAwait(false);
            await db.Allowances.Where(a => a.ExpiresAt < now).ExecuteDeleteAsync(ct).ConfigureAwait(false);
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Writing {Count} prompt security detections failed; retrying")]
    private static partial void LogWriteFailed(ILogger logger, Exception ex, int count);

    [LoggerMessage(Level = LogLevel.Critical, Message = "Prompt security detections were not written at shutdown ({Count})")]
    private static partial void LogShutdownLoss(ILogger logger, Exception ex, int count);
}
