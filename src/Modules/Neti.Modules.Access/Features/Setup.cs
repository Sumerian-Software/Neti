using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Neti.Abstractions.Audit;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Access;

/// <summary>Makes the holder of the setup code the owner of a Neti that has none, and uses the code up. One claim wins across nodes.</summary>
public static partial class ClaimOwnershipHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<bool> Handle(
        ClaimOwnership command, AccessStore store, AccessPolicy policy, IAuditWriter audit, IMessageContext messaging, ILogger<AccessPolicy> logger,
        CancellationToken cancellationToken) {
        if (policy.HasConfiguredOwners) {
            return false;
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var transaction = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await using (transaction.ConfigureAwait(false)) {
                await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock(hashtextextended('neti.access.setup', 0))", cancellationToken)
                    .ConfigureAwait(false);
                var setup = await db.Setup.FirstOrDefaultAsync(s => s.Id == 1, cancellationToken).ConfigureAwait(false);
                if (await db.Owners.AnyAsync(cancellationToken).ConfigureAwait(false)
                    || setup is not { CodeHash: not null } || setup.ExpiresAt < store.Time.GetUtcNow()
                    || setup.FailedAttempts >= SetupCodes.MaxAttempts || !SetupCodes.Matches(command.Code, setup.CodeHash)) {
                    return false;
                }
                db.Owners.Add(new OwnerRecord { Subject = command.Subject, Name = command.Name, ClaimedAt = store.Time.GetUtcNow() });
                setup.CodeHash = null;
                setup.ExpiresAt = null;
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
                await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        policy.Invalidate();
        LogClaimed(logger, command.Subject);
        await audit.WriteAsync(new AuditEvent {
            Action = "access.owner.claimed",
            Outcome = AuditOutcome.Success,
            Actor = command.Subject,
            ActorName = command.Name,
            Target = command.Name ?? command.Subject,
            Reason = "claimed with the setup code during first-time setup",
        }, cancellationToken).ConfigureAwait(false);
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        return true;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "{Subject} became Neti's owner with the setup code")]
    private static partial void LogClaimed(ILogger logger, string subject);
}

/// <summary>Marks a setup checklist step as handled.</summary>
public static class AcknowledgeSetupStepHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(AcknowledgeSetupStep command, AccessStore store, IAuditWriter audit, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var setup = await db.Setup.FirstOrDefaultAsync(s => s.Id == 1, cancellationToken).ConfigureAwait(false);
            if (setup is null) {
                setup = new SetupRecord();
                db.Setup.Add(setup);
            }
            if (!setup.Acknowledged.Contains(command.Step.ToString())) {
                setup.Acknowledged = [.. setup.Acknowledged, command.Step.ToString()];
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        await audit.WriteAsync(new AuditEvent {
            Action = "access.setup.step", Outcome = AuditOutcome.Success, Actor = command.Actor.Subject, ActorName = command.Actor.Name,
            Target = command.Step.ToString(),
        }, cancellationToken).ConfigureAwait(false);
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
