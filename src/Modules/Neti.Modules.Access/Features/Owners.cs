using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

/// <summary>Makes a person an owner; only an owner may.</summary>
public static class AddOwnerHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        AddOwner command, AccessDbContext db, AccessStore store, AccessPolicy policy, AuditScope audit, IMessageContext messaging,
        CancellationToken cancellationToken) {
        if (!(await policy.ForAsync(command.Actor.Subject, cancellationToken).ConfigureAwait(false)).Owner) {
            return audit.Deny("Only an owner can make someone an owner.");
        }
        if (string.IsNullOrWhiteSpace(command.Subject) || !command.Subject.Contains(':', StringComparison.Ordinal) || command.Subject.Length > 300) {
            return audit.Refuse("Pick someone who has signed in.");
        }
        if (await db.Owners.AnyAsync(o => o.Subject == command.Subject, cancellationToken).ConfigureAwait(false)) {
            audit.Unchanged();
            return AccessResult.Ok();
        }
        db.Owners.Add(new OwnerRecord { Subject = command.Subject, Name = command.Name, ClaimedAt = store.Time.GetUtcNow() });
        audit.Changed(command.Name ?? command.Subject, command.Subject);
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        policy.Invalidate();
        return AccessResult.Ok();
    }
}

/// <summary>Removes an owner added in the admin interface; never the last one.</summary>
public static class RemoveOwnerHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        RemoveOwner command, AccessDbContext db, AccessPolicy policy, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (!(await policy.ForAsync(command.Actor.Subject, cancellationToken).ConfigureAwait(false)).Owner) {
            return audit.Deny("Only an owner can remove an owner.");
        }
        var setup = await db.Setup.FirstOrDefaultAsync(s => s.Id == 1, cancellationToken).ConfigureAwait(false);
        if (setup is null) {
            setup = new SetupRecord();
            db.Setup.Add(setup);
        }
        var record = await db.Owners.FirstOrDefaultAsync(o => o.Subject == command.Subject, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            return audit.Refuse("That owner is named in configuration; change it there.");
        }
        var others = await db.Owners.CountAsync(o => o.Subject != command.Subject, cancellationToken).ConfigureAwait(false);
        if (others == 0 && !policy.HasConfiguredOwners) {
            return audit.Refuse("Neti needs at least one owner. Make someone else an owner first.");
        }
        db.Owners.Remove(record);
        setup.OwnersChangedAt = DateTimeOffset.UtcNow;
        audit.Changed(record.Name ?? record.Subject, record.Subject);
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        policy.Invalidate();
        return AccessResult.Ok();
    }
}
