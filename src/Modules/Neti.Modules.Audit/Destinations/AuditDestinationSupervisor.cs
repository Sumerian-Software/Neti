using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Neti.Abstractions.Security;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

/// <summary>
/// Runs a sender for every enabled destination added in the admin UI, and restarts it when the destination changes.
/// Every node runs one; each sender's leader lock still lets only one node ship a destination at a time. Public only so
/// Wolverine's generated handlers can take it.
/// </summary>
public sealed partial class AuditDestinationSupervisor : BackgroundService {
    private static readonly TimeSpan Poll = TimeSpan.FromMinutes(1);
    private readonly IDbContextFactory<AuditDbContext> _databases;
    private readonly AuditExportStore _exportStore;
    private readonly AuditMetrics _metrics;
    private readonly ISecretProtector _protector;
    private readonly TimeProvider _time;
    private readonly bool _publicOnly;
    private readonly ILogger<AuditExportWorker> _workerLogger;
    private readonly ILogger<AuditDestinationSupervisor> _logger;
    private readonly SemaphoreSlim _changed = new(0);
    private readonly Dictionary<Guid, (uint Version, AuditExportWorker Worker)> _running = [];

    internal AuditDestinationSupervisor(
        IDbContextFactory<AuditDbContext> databases, AuditExportStore exportStore, AuditMetrics metrics, ISecretProtector protector,
        TimeProvider time, bool publicOnly, ILogger<AuditExportWorker> workerLogger, ILogger<AuditDestinationSupervisor> logger) {
        _databases = databases;
        _exportStore = exportStore;
        _metrics = metrics;
        _protector = protector;
        _time = time;
        _publicOnly = publicOnly;
        _workerLogger = workerLogger;
        _logger = logger;
    }

    internal void Reload() => _changed.Release();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        while (!stoppingToken.IsCancellationRequested) {
            try {
                await SyncAsync(stoppingToken).ConfigureAwait(false);
            } catch (Exception ex) when (ex is not OperationCanceledException) {
                LogSyncFailed(_logger, ex);
            }
            try {
                await _changed.WaitAsync(Poll, stoppingToken).ConfigureAwait(false);
                while (_changed.CurrentCount > 0) {
                    await _changed.WaitAsync(stoppingToken).ConfigureAwait(false);
                }
            } catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) {
                return;
            }
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken) {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        foreach (var id in _running.Keys.ToList()) {
            await StopWorkerAsync(id, cancellationToken).ConfigureAwait(false);
        }
    }

    public override void Dispose() {
        _changed.Dispose();
        base.Dispose();
    }

    private async Task SyncAsync(CancellationToken ct) {
        var db = await _databases.CreateDbContextAsync(ct).ConfigureAwait(false);
        List<AuditDestinationRecord> wanted;
        await using (db.ConfigureAwait(false)) {
            wanted = await db.Destinations.AsNoTracking().Where(d => d.Enabled).ToListAsync(ct).ConfigureAwait(false);
        }
        foreach (var id in _running.Keys.Where(id => wanted.All(w => w.Id != id || w.Version != _running[id].Version)).ToList()) {
            await StopWorkerAsync(id, ct).ConfigureAwait(false);
        }
        foreach (var record in wanted.Where(w => !_running.ContainsKey(w.Id))) {
            var options = new AuditExportOptions {
                Name = DestinationRules.ExporterName(record.Id),
                Type = record.Type == AuditDestinationType.Webhook ? "webhook" : ExportTypes.Otlp,
                ExportExisting = record.SendHistory,
                BatchSize = record.Type == AuditDestinationType.Webhook ? 100 : 500,
            };
            var snapshot = record;
#pragma warning disable CA2000 // Owned by _running and disposed in StopWorkerAsync.
            var worker = new AuditExportWorker(options, () => DestinationRules.CreateExporter(snapshot, _protector, _time, _publicOnly), _exportStore, _metrics, _time, _workerLogger);
#pragma warning restore CA2000
            await worker.StartAsync(ct).ConfigureAwait(false);
            _running[record.Id] = (record.Version, worker);
        }
    }

    private async Task StopWorkerAsync(Guid id, CancellationToken ct) {
        if (_running.Remove(id, out var entry)) {
            await entry.Worker.StopAsync(ct).ConfigureAwait(false);
            entry.Worker.Dispose();
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not load audit destinations; retrying shortly")]
    private static partial void LogSyncFailed(ILogger logger, Exception ex);
}
