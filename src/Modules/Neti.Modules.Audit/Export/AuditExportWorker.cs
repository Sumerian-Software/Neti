using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Neti.Modules.Audit;

/// <summary>
/// Ships one exporter's events. Across nodes exactly one worker per exporter is the leader (a Postgres advisory lock);
/// it advances the checkpoint only after the destination accepted a batch, so delivery is at least once.
/// </summary>
internal sealed partial class AuditExportWorker(
    AuditExportOptions options,
    Func<IAuditExporter> createExporter,
    AuditExportDatabase database,
    AuditMetrics metrics,
    ILogger<AuditExportWorker> logger) : BackgroundService {
    private static readonly TimeSpan LeaderRetry = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(30);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        var backoff = TimeSpan.FromSeconds(1);
        while (!stoppingToken.IsCancellationRequested) {
            try {
                var connection = await database.OpenLeaderConnectionAsync(stoppingToken).ConfigureAwait(false);
                await using (connection.ConfigureAwait(false)) {
                    if (!await AuditExportDatabase.TryBecomeLeaderAsync(connection, options.Name, stoppingToken).ConfigureAwait(false)) {
                        await Task.Delay(LeaderRetry, stoppingToken).ConfigureAwait(false);
                        continue;
                    }
                    var exporter = createExporter();
                    await using (exporter.ConfigureAwait(false)) {
                        var position = await AuditExportDatabase.ClaimAsync(connection, options.Name, options.ExportExisting,
                            Environment.MachineName, exporter.Destination, stoppingToken).ConfigureAwait(false);
                        LogLeading(logger, options.Name, exporter.Destination);
                        backoff = TimeSpan.FromSeconds(1);
                        await PumpAsync(connection, exporter, position, stoppingToken).ConfigureAwait(false);
                    }
                }
            } catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
                return;
            } catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException or IOException) {
                LogDatabaseFailure(logger, ex, options.Name, backoff);
                await Task.Delay(backoff, stoppingToken).ConfigureAwait(false);
                backoff = Next(backoff);
            }
        }
    }

    private async Task PumpAsync(NpgsqlConnection connection, IAuditExporter exporter, ExportPosition position, CancellationToken ct) {
        var backoff = TimeSpan.FromSeconds(1);
        while (!ct.IsCancellationRequested) {
            var batch = await AuditExportDatabase.ReadAfterAsync(connection, position, options.BatchSize, ct).ConfigureAwait(false);
            if (batch.Count == 0) {
                await Task.Delay(options.PollInterval, ct).ConfigureAwait(false);
                continue;
            }
            string? warning;
            try {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(SendTimeout);
                warning = await exporter.SendAsync(batch.Select(b => b.Event).ToList(), timeout.Token).ConfigureAwait(false);
            } catch (Exception ex) when (!ct.IsCancellationRequested) {
                metrics.ExportFailed(options.Name);
                LogSendFailure(logger, ex, options.Name, batch.Count, backoff);
                await AuditExportDatabase.RecordFailureAsync(connection, options.Name, $"{ex.GetType().Name}: {ex.Message}", ct)
                    .ConfigureAwait(false);
                await Task.Delay(backoff, ct).ConfigureAwait(false);
                backoff = Next(backoff);
                continue;
            }
            if (warning is not null) {
                LogWarning(logger, options.Name, warning);
            }
            position = batch[^1].Position;
            await AuditExportDatabase.AdvanceAsync(connection, options.Name, position, batch.Count, warning, ct).ConfigureAwait(false);
            metrics.Exported(options.Name, batch.Count);
            backoff = TimeSpan.FromSeconds(1);
        }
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
