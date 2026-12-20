using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;
using Wolverine;

namespace Neti.Modules.Audit;

/// <summary>Adds a destination; by default it receives only events recorded from now on.</summary>
public static class CreateAuditDestinationHandler {
    private const int MaxDestinations = 20;

    /// <summary>Wolverine handler.</summary>
    public static async Task<AuditDestinationResult> Handle(
        CreateAuditDestination command, AuditDbContext db, AuditDestinationStore store, AuditScope audit, IMessageContext messaging,
        CancellationToken cancellationToken) {
        if (DestinationRules.Invalid(command.Settings, store.Protector) is { } error) {
            return audit.Refuse(error);
        }
        if (await DestinationRules.PrivateTargetAsync(command.Settings.Url, store.PublicOnly, cancellationToken).ConfigureAwait(false) is { } unreachable) {
            return audit.Refuse(unreachable);
        }
        var names = await db.Destinations.Select(d => d.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        if (names.Count >= MaxDestinations) {
            return audit.Refuse($"Neti supports up to {MaxDestinations} destinations.");
        }
        if (names.Contains(command.Settings.Name.Trim(), StringComparer.OrdinalIgnoreCase)) {
            return audit.Refuse("Another destination already has that name.");
        }
        var now = store.Time.GetUtcNow();
        var who = DestinationChanges.Who(command.Actor);
        var record = new AuditDestinationRecord {
            Id = Guid.CreateVersion7(), SendHistory = command.Settings.SendHistory,
            CreatedAt = now, CreatedBy = who, UpdatedAt = now, UpdatedBy = who,
        };
        DestinationRules.Apply(record, command.Settings, store.Protector);
        db.Destinations.Add(record);
        audit.Changed(record.Name, DestinationChanges.Describe(record));
        await messaging.PublishAsync(new AuditDestinationsChanged()).ConfigureAwait(false);
        return AuditDestinationResult.Ok();
    }
}
