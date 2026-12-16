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
        CreateAuditDestination command, AuditDestinationStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (DestinationRules.Invalid(command.Settings, store.Protector) is { } error) {
            return AuditDestinationResult.Fail(error);
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        AuditDestinationRecord record;
        await using (db.ConfigureAwait(false)) {
            var names = await db.Destinations.Select(d => d.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            if (names.Count >= MaxDestinations) {
                return AuditDestinationResult.Fail($"Neti supports up to {MaxDestinations} destinations.");
            }
            if (names.Contains(command.Settings.Name.Trim(), StringComparer.OrdinalIgnoreCase)) {
                return AuditDestinationResult.Fail("Another destination already has that name.");
            }
            var now = store.Time.GetUtcNow();
            var who = DestinationChanges.Who(command.Actor);
            record = new AuditDestinationRecord {
                Id = Guid.CreateVersion7(), SendHistory = command.Settings.SendHistory,
                CreatedAt = now, CreatedBy = who, UpdatedAt = now, UpdatedBy = who,
            };
            DestinationRules.Apply(record, command.Settings, store.Protector);
            db.Destinations.Add(record);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await DestinationChanges.ChangedAsync(audit, messaging, "audit.destination.created", command.Actor, record, cancellationToken).ConfigureAwait(false);
        return AuditDestinationResult.Ok();
    }
}
