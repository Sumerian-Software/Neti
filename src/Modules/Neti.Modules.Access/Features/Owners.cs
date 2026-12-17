using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Access;

/// <summary>Makes a person an owner; only an owner may.</summary>
public static class AddOwnerHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        AddOwner command, AccessStore store, AccessPolicy policy, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (!(await policy.ForAsync(command.Actor.Subject, cancellationToken).ConfigureAwait(false)).Owner) {
            return AccessResult.Fail("Only an owner can make someone an owner.");
        }
        if (string.IsNullOrWhiteSpace(command.Subject) || !command.Subject.Contains(':', StringComparison.Ordinal) || command.Subject.Length > 300) {
            return AccessResult.Fail("Pick someone who has signed in.");
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            if (await db.Owners.AnyAsync(o => o.Subject == command.Subject, cancellationToken).ConfigureAwait(false)) {
                return AccessResult.Ok();
            }
            db.Owners.Add(new OwnerRecord { Subject = command.Subject, Name = command.Name, ClaimedAt = store.Time.GetUtcNow() });
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        policy.Invalidate();
        await AccessChanges.ChangedAsync(audit, messaging, "access.owner.added", command.Actor, command.Name ?? command.Subject, command.Subject, cancellationToken)
            .ConfigureAwait(false);
        return AccessResult.Ok();
    }
}

/// <summary>Removes an owner added in the admin interface; never the last one.</summary>
public static class RemoveOwnerHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        RemoveOwner command, AccessStore store, AccessPolicy policy, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (!(await policy.ForAsync(command.Actor.Subject, cancellationToken).ConfigureAwait(false)).Owner) {
            return AccessResult.Fail("Only an owner can remove an owner.");
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        OwnerRecord? record;
        await using (db.ConfigureAwait(false)) {
            var transaction = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await using (transaction.ConfigureAwait(false)) {
                await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock(hashtextextended('neti.access.setup', 0))", cancellationToken).ConfigureAwait(false);
                record = await db.Owners.FirstOrDefaultAsync(o => o.Subject == command.Subject, cancellationToken).ConfigureAwait(false);
                if (record is null) {
                    return AccessResult.Fail("That owner is named in configuration; change it there.");
                }
                var others = await db.Owners.CountAsync(o => o.Subject != command.Subject, cancellationToken).ConfigureAwait(false);
                if (others == 0 && !policy.HasConfiguredOwners) {
                    return AccessResult.Fail("Neti needs at least one owner. Make someone else an owner first.");
                }
                db.Owners.Remove(record);
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
                await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        policy.Invalidate();
        await AccessChanges.ChangedAsync(audit, messaging, "access.owner.removed", command.Actor, record.Name ?? record.Subject, record.Subject, cancellationToken)
            .ConfigureAwait(false);
        return AccessResult.Ok();
    }
}
