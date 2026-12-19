using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

internal sealed class AuditExportStatus(IDbContextFactory<AuditDbContext> databases, IOptions<AuditOptions> options, IAuditDestinations destinations)
    : IAuditExportStatus {
    public async ValueTask<IReadOnlyList<AuditExportState>> ListAsync(CancellationToken cancellationToken) {
        var configured = options.Value.Exports;
        var added = await destinations.ListAsync(cancellationToken).ConfigureAwait(false);
        if (configured.Count == 0 && added.Count == 0) {
            return [];
        }
        var saved = new Dictionary<string, AuditExportState>(StringComparer.Ordinal);
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var rows = await db.Checkpoints.AsNoTracking().Where(c => c.Exporter != AuditExportStore.RetentionLease)
                .Select(c => new { Checkpoint = c, Pending = db.Events.LongCount(e => e.Id > c.EventId) })
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            foreach (var row in rows) {
                var c = row.Checkpoint;
                saved[c.Exporter] = new AuditExportState(c.Exporter, "", c.Destination ?? "", true, c.EventId == 0 ? null : c.EventId, c.Exported,
                    row.Pending, c.LastSuccessAt, c.LastError, c.LastErrorAt, c.ConsecutiveFailures, c.Node);
            }
        }
        var fromConfig = configured.Select(o => saved.TryGetValue(o.Name, out var state)
            ? state with { Type = o.Type, Enabled = o.Enabled }
            : new AuditExportState(o.Name, o.Type, "", o.Enabled, null, 0, 0, null, null, null, 0, null));
        var fromUi = added.Select(d => {
            var type = d.Type == AuditDestinationType.Webhook ? "webhook" : ExportTypes.Otlp;
            var url = d.Url.GetLeftPart(UriPartial.Path);
            return saved.TryGetValue(DestinationRules.ExporterName(d.Id), out var state)
                ? state with { Name = d.Name, Type = type, Enabled = d.Enabled, DestinationId = d.Id, Destination = url }
                : new AuditExportState(d.Name, type, url, d.Enabled, null, 0, 0, null, null, null, 0, null, d.Id);
        });
        return [.. fromConfig, .. fromUi];
    }
}
