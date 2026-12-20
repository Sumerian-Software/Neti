using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Microsoft.EntityFrameworkCore;

namespace Neti.Modules.Audit;

/// <summary>
/// Deletes events older than the retention period, hourly, on one node at a time. Events an enabled exporter or
/// destination has not delivered yet are kept until it has.
/// </summary>
internal sealed partial class AuditRetention(
    IDbContextFactory<AuditDbContext> databases, AuditExportStore store, TimeProvider time, IOptions<AuditOptions> options, IAuditWriter audit,
    ILogger<AuditRetention> logger) : BackgroundService {
    private readonly string _node = $"{Environment.MachineName}/{Environment.ProcessId}";
    private const int Batch = 5000;
    private static readonly TimeSpan Every = TimeSpan.FromHours(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        if (options.Value.RetentionDays <= 0) {
            return;
        }
        try {
            await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken).ConfigureAwait(false);
            while (!stoppingToken.IsCancellationRequested) {
                try {
                    await PurgeAsync(stoppingToken).ConfigureAwait(false);
                } catch (Exception ex) when (ex is not OperationCanceledException) {
                    LogPurgeFailed(logger, ex);
                }
                await Task.Delay(Every, stoppingToken).ConfigureAwait(false);
            }
        } catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
        }
    }

    private async Task PurgeAsync(CancellationToken ct) {
        var days = Math.Max(30, options.Value.RetentionDays);
        if (await store.TryLeadAsync(AuditExportStore.RetentionLease, _node, "", fromStart: true, ct).ConfigureAwait(false) is null) {
            return;
        }
        var db = await databases.CreateDbContextAsync(ct).ConfigureAwait(false);
        long deleted = 0;
        await using (db.ConfigureAwait(false)) {
            var active = options.Value.Exports.Where(e => e.Enabled).Select(e => e.Name).ToList();
            var destinations = await db.Destinations.Where(d => d.Enabled).Select(d => d.Id).ToListAsync(ct).ConfigureAwait(false);
            active.AddRange(destinations.Select(DestinationRules.ExporterName));
            var delivered = await db.Checkpoints.Where(c => active.Contains(c.Exporter)).MinAsync(c => (long?)c.EventId, ct).ConfigureAwait(false)
                ?? long.MaxValue;
            var cutoff = time.GetUtcNow().AddDays(-days);
            while (!ct.IsCancellationRequested) {
                var rows = await db.Events.Where(e => e.OccurredAt < cutoff && e.Id <= delivered).OrderBy(e => e.Id).Take(Batch)
                    .ExecuteDeleteAsync(ct).ConfigureAwait(false);
                deleted += rows;
                if (rows < Batch) {
                    break;
                }
            }
        }
        if (deleted > 0) {
            LogPurged(logger, deleted, days);
            await audit.WriteAsync(new AuditEvent {
                Action = "audit.purged",
                Outcome = AuditOutcome.Success,
                Reason = $"deleted {deleted} events older than {days} days",
            }, ct).ConfigureAwait(false);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Deleted {Count} audit events older than {Days} days")]
    private static partial void LogPurged(ILogger logger, long count, int days);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Audit retention could not run; it tries again in an hour")]
    private static partial void LogPurgeFailed(ILogger logger, Exception ex);
}
