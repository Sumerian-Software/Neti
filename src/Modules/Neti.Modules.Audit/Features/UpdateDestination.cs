using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;
using Wolverine;

namespace Neti.Modules.Audit;

/// <summary>Changes a destination. It carries on from where it was, so nothing is resent or skipped.</summary>
public static class UpdateAuditDestinationHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AuditDestinationResult> Handle(
        UpdateAuditDestination command, AuditDestinationStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (DestinationRules.Invalid(command.Settings, store.Protector) is { } error) {
            return AuditDestinationResult.Fail(error);
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        AuditDestinationRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.Destinations.FirstOrDefaultAsync(d => d.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return AuditDestinationResult.Fail("That destination no longer exists.");
            }
            var name = command.Settings.Name.Trim();
            var others = await db.Destinations.Where(d => d.Id != command.Id).Select(d => d.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            if (others.Contains(name, StringComparer.OrdinalIgnoreCase)) {
                return AuditDestinationResult.Fail("Another destination already has that name.");
            }
            DestinationRules.Apply(record, command.Settings, store.Protector);
            record.UpdatedAt = store.Time.GetUtcNow();
            record.UpdatedBy = DestinationChanges.Who(command.Actor);
            try {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            } catch (DbUpdateConcurrencyException) {
                return AuditDestinationResult.Fail("Someone else changed this destination; reload and try again.");
            }
        }
        await DestinationChanges.ChangedAsync(audit, messaging, "audit.destination.changed", command.Actor, record, cancellationToken).ConfigureAwait(false);
        return AuditDestinationResult.Ok();
    }
}
