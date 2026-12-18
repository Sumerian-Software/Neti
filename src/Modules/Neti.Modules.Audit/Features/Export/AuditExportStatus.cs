using Microsoft.Extensions.Options;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

internal sealed class AuditExportStatus(AuditExportDatabase database, IOptions<AuditOptions> options, IAuditDestinations destinations)
    : IAuditExportStatus {
    public async ValueTask<IReadOnlyList<AuditExportState>> ListAsync(CancellationToken cancellationToken) {
        var configured = options.Value.Exports;
        var added = await destinations.ListAsync(cancellationToken).ConfigureAwait(false);
        if (configured.Count == 0 && added.Count == 0) {
            return [];
        }
        var ct = cancellationToken;
        var saved = new Dictionary<string, AuditExportState>(StringComparer.Ordinal);
        var command = database.Shared.CreateCommand("""
            SELECT c.exporter, c.destination, c.event_id, c.exported, c.last_success_at, c.last_error, c.last_error_at,
                   c.consecutive_failures, c.node,
                   (SELECT count(*) FROM audit.events e WHERE (e.tx_id, e.id) > (c.tx_id, c.event_id)) AS pending
            FROM audit.export_checkpoints c
            """);
        await using (command.ConfigureAwait(false)) {
            var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
            await using (reader.ConfigureAwait(false)) {
                while (await reader.ReadAsync(ct).ConfigureAwait(false)) {
                    var name = await reader.GetFieldValueAsync<string>(0, ct).ConfigureAwait(false);
                    var lastEvent = await reader.GetFieldValueAsync<long>(2, ct).ConfigureAwait(false);
                    saved[name] = new AuditExportState(
                        name,
                        "",
                        await AuditExportDatabase.OrNullAsync<string>(reader, 1, ct).ConfigureAwait(false) ?? "",
                        true,
                        lastEvent == 0 ? null : lastEvent,
                        await reader.GetFieldValueAsync<long>(3, ct).ConfigureAwait(false),
                        await reader.GetFieldValueAsync<long>(9, ct).ConfigureAwait(false),
                        await AuditExportDatabase.OrNullValueAsync<DateTimeOffset>(reader, 4, ct).ConfigureAwait(false),
                        await AuditExportDatabase.OrNullAsync<string>(reader, 5, ct).ConfigureAwait(false),
                        await AuditExportDatabase.OrNullValueAsync<DateTimeOffset>(reader, 6, ct).ConfigureAwait(false),
                        await reader.GetFieldValueAsync<int>(7, ct).ConfigureAwait(false),
                        await AuditExportDatabase.OrNullAsync<string>(reader, 8, ct).ConfigureAwait(false));
                }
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

/// <summary>Memory mode has no audit export: exporting relies on Postgres transaction ids to deliver every event once, in order.</summary>
internal sealed class NoAuditExports : IAuditExportStatus {
    public ValueTask<IReadOnlyList<AuditExportState>> ListAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<IReadOnlyList<AuditExportState>>([]);
}
