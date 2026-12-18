using Neti.Persistence;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;
using Wolverine;

namespace Neti.Modules.Audit;

/// <summary>Removes a destination and its position in the trail.</summary>
public static class DeleteAuditDestinationHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AuditDestinationResult> Handle(
        DeleteAuditDestination command, AuditDbContext db, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var record = await db.Destinations.FirstOrDefaultAsync(d => d.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            audit.Unchanged();
            return AuditDestinationResult.Ok();
        }
        db.Destinations.Remove(record);
        var exporter = DestinationRules.ExporterName(record.Id);
        if (!NetiStorage.IsMemory(db)) {
            await db.Database.ExecuteSqlAsync($"DELETE FROM audit.export_checkpoints WHERE exporter = {exporter}", cancellationToken).ConfigureAwait(false);
        }
        audit.Changed(record.Name, DestinationChanges.Describe(record));
        await messaging.PublishAsync(new AuditDestinationsChanged()).ConfigureAwait(false);
        return AuditDestinationResult.Ok();
    }
}
