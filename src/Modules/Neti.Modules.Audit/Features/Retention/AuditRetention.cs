using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Npgsql;

namespace Neti.Modules.Audit;

/// <summary>
/// Deletes events older than the retention period, hourly, on one node at a time. Events an enabled exporter or
/// destination has not delivered yet are kept until it has.
/// </summary>
internal sealed partial class AuditRetention(
    AuditExportDatabase database, IOptions<AuditOptions> options, IAuditWriter audit, ILogger<AuditRetention> logger) : BackgroundService {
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
        var exporters = options.Value.Exports.Where(e => e.Enabled).Select(e => e.Name).ToArray();
        var connection = await database.OpenLeaderConnectionAsync(ct).ConfigureAwait(false);
        long deleted = 0;
        await using (connection.ConfigureAwait(false)) {
            if (!await AuditExportDatabase.TryBecomeLeaderAsync(connection, "retention", ct).ConfigureAwait(false)) {
                return;
            }
            while (!ct.IsCancellationRequested) {
                var command = new NpgsqlCommand("""
                    WITH active AS (
                        SELECT c.tx_id, c.event_id FROM audit.export_checkpoints c
                        WHERE c.exporter = ANY(@configured)
                           OR c.exporter IN (SELECT 'ui:' || translate(rtrim(encode(uuid_send(d.id), 'base64'), '='), '+/', '-_')
                                             FROM audit.destinations d WHERE d.enabled))
                    DELETE FROM audit.events WHERE id IN (
                        SELECT e.id FROM audit.events e
                        WHERE e.occurred_at < now() - make_interval(days => @days)
                          AND NOT EXISTS (SELECT 1 FROM active a WHERE (e.tx_id, e.id) > (a.tx_id, a.event_id))
                        ORDER BY e.id LIMIT @batch)
                    """, connection);
                await using (command.ConfigureAwait(false)) {
                    command.Parameters.AddWithValue("configured", exporters);
                    command.Parameters.AddWithValue("days", days);
                    command.Parameters.AddWithValue("batch", Batch);
                    var rows = await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                    deleted += rows;
                    if (rows < Batch) {
                        break;
                    }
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
