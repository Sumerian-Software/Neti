using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;
using Wolverine;

namespace Neti.Modules.Audit;

/// <summary>Removes a destination and its position in the trail.</summary>
public static class DeleteAuditDestinationHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AuditDestinationResult> Handle(
        DeleteAuditDestination command, AuditDestinationStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        AuditDestinationRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.Destinations.FirstOrDefaultAsync(d => d.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return AuditDestinationResult.Ok();
            }
            db.Destinations.Remove(record);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            var exporter = DestinationRules.ExporterName(record.Id);
            await db.Database.ExecuteSqlAsync($"DELETE FROM audit.export_checkpoints WHERE exporter = {exporter}", cancellationToken).ConfigureAwait(false);
        }
        await DestinationChanges.ChangedAsync(audit, messaging, "audit.destination.deleted", command.Actor, record, cancellationToken).ConfigureAwait(false);
        return AuditDestinationResult.Ok();
    }
}
