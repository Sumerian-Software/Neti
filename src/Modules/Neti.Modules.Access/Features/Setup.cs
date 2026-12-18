using Neti.Persistence;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Neti.Abstractions.Audit;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

/// <summary>Makes the holder of the setup code the owner of a Neti that has none, and uses the code up. One claim wins across nodes.</summary>
public static partial class ClaimOwnershipHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<bool> Handle(
        ClaimOwnership command, AccessDbContext db, AccessStore store, AccessPolicy policy, AuditScope audit, IMessageContext messaging,
        ILogger<AccessPolicy> logger, CancellationToken cancellationToken) {
        if (policy.HasConfiguredOwners) {
            audit.Unchanged();
            return false;
        }
        if (!NetiStorage.IsMemory(db)) {
            await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock(hashtextextended('neti.access.setup', 0))", cancellationToken)
            .ConfigureAwait(false);
        }
        var setup = await db.Setup.FirstOrDefaultAsync(s => s.Id == 1, cancellationToken).ConfigureAwait(false);
        if (await db.Owners.AnyAsync(cancellationToken).ConfigureAwait(false)
            || setup is not { CodeHash: not null } || setup.ExpiresAt < store.Time.GetUtcNow()
            || SetupCodes.IsLocked(setup, store.Time.GetUtcNow()) || !SetupCodes.Matches(command.Code, setup.CodeHash)) {
            audit.Unchanged();
            return false;
        }
        db.Owners.Add(new OwnerRecord { Subject = command.Subject, Name = command.Name, ClaimedAt = store.Time.GetUtcNow() });
        setup.CodeHash = null;
        setup.ExpiresAt = null;
        audit.Changed(command.Name ?? command.Subject, "claimed with the setup code during first-time setup");
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        policy.Invalidate();
        LogClaimed(logger, command.Subject);
        return true;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "{Subject} became Neti's owner with the setup code")]
    private static partial void LogClaimed(ILogger logger, string subject);
}

/// <summary>Marks a setup checklist step as handled.</summary>
public static class AcknowledgeSetupStepHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(AcknowledgeSetupStep command, AccessDbContext db, AuditScope audit, CancellationToken cancellationToken) {
        var setup = await db.Setup.FirstOrDefaultAsync(s => s.Id == 1, cancellationToken).ConfigureAwait(false);
        if (setup is null) {
            setup = new SetupRecord();
            db.Setup.Add(setup);
        }
        if (!setup.Acknowledged.Contains(command.Step.ToString())) {
            setup.Acknowledged = [.. setup.Acknowledged, command.Step.ToString()];
        }
        audit.Changed(command.Step.ToString());
    }
}

/// <summary>Hides the setup checklist.</summary>
public static class DismissSetupHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(DismissSetup command, AccessStore store, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var setup = await db.Setup.FirstOrDefaultAsync(s => s.Id == 1, cancellationToken).ConfigureAwait(false);
            if (setup is null) {
                setup = new SetupRecord();
                db.Setup.Add(setup);
            }
            setup.DismissedAt ??= store.Time.GetUtcNow();
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}
