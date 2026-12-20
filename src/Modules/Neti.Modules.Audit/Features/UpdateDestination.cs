using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;
using Wolverine;

namespace Neti.Modules.Audit;

/// <summary>Changes a destination. It carries on from where it was, so nothing is resent or skipped.</summary>
public static class UpdateAuditDestinationHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AuditDestinationResult> Handle(
        UpdateAuditDestination command, AuditDbContext db, AuditDestinationStore store, AuditScope audit, IMessageContext messaging,
        CancellationToken cancellationToken) {
        if (DestinationRules.Invalid(command.Settings, store.Protector) is { } error) {
            return audit.Refuse(error);
        }
        if (await DestinationRules.PrivateTargetAsync(command.Settings.Url, store.PublicOnly, cancellationToken).ConfigureAwait(false) is { } unreachable) {
            return audit.Refuse(unreachable);
        }
        var record = await db.Destinations.FirstOrDefaultAsync(d => d.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            return audit.Refuse("That destination no longer exists.");
        }
        var name = command.Settings.Name.Trim();
        var others = await db.Destinations.Where(d => d.Id != command.Id).Select(d => d.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        if (others.Contains(name, StringComparer.OrdinalIgnoreCase)) {
            return audit.Refuse("Another destination already has that name.");
        }
        DestinationRules.Apply(record, command.Settings, store.Protector);
        record.UpdatedAt = store.Time.GetUtcNow();
        record.UpdatedBy = DestinationChanges.Who(command.Actor);
        try {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        } catch (DbUpdateConcurrencyException) {
            return audit.Refuse("Someone else changed this destination; reload and try again.");
        }
        audit.Changed(record.Name, DestinationChanges.Describe(record));
        await messaging.PublishAsync(new AuditDestinationsChanged()).ConfigureAwait(false);
        return AuditDestinationResult.Ok();
    }
}
