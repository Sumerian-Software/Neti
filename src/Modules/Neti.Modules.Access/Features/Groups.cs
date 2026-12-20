using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

internal static class GroupRules {
    public static string? Invalid(AccessGroupSettings s) {
        if (string.IsNullOrWhiteSpace(s.Name) || s.Name.Trim().Length > 60) {
            return "Give the group a name of up to 60 characters.";
        }
        if (s.Description is { Length: > 300 }) {
            return "Keep the description to 300 characters.";
        }
        if (s.Subjects.Count > 1000 || s.Subjects.Any(x => string.IsNullOrWhiteSpace(x) || x.Length > 300)) {
            return "Add at most 1000 people.";
        }
        if (s.Claims.Count > 50 || s.Claims.Any(c => string.IsNullOrWhiteSpace(c.Claim) || c.Claim.Length > 200 || string.IsNullOrWhiteSpace(c.Value) || c.Value.Length > 300)) {
            return "Each claim rule needs a claim type and a value; use at most 50.";
        }
        return null;
    }

    public static void Apply(GroupRecord record, AccessGroupSettings s) {
        record.Name = s.Name.Trim();
        record.Description = string.IsNullOrWhiteSpace(s.Description) ? null : s.Description.Trim();
        record.Subjects = [.. s.Subjects.Select(x => x.Trim()).Distinct(StringComparer.Ordinal)];
        record.Claims = AccessJson.From(s.Claims.Select(c => new ClaimMatch(c.Claim.Trim(), c.Value.Trim())).Distinct());
    }

    public static string Describe(GroupRecord g) {
        var claims = AccessJson.Matches(g.Claims);
        return $"{g.Subjects.Count} people" + (claims.Count > 0 ? "; " + string.Join(", ", claims.Select(c => $"{c.Claim}={c.Value}")) : "");
    }
}

/// <summary>Adds a group.</summary>
public static class CreateAccessGroupHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        CreateAccessGroup command, AccessDbContext db, AccessStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (GroupRules.Invalid(command.Settings) is { } error) {
            return audit.Refuse(error);
        }
        var names = await db.Groups.Select(g => g.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        if (names.Contains(command.Settings.Name.Trim(), StringComparer.OrdinalIgnoreCase)) {
            return audit.Refuse("Another group already has that name.");
        }
        var now = store.Time.GetUtcNow();
        var who = AccessChanges.Who(command.Actor);
        var record = new GroupRecord { Id = Guid.CreateVersion7(), CreatedAt = now, CreatedBy = who, UpdatedAt = now, UpdatedBy = who };
        GroupRules.Apply(record, command.Settings);
        db.Groups.Add(record);
        audit.Changed(record.Name, GroupRules.Describe(record));
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        return AccessResult.Ok();
    }
}

/// <summary>Changes a group; members gain or lose access on every node within seconds.</summary>
public static class UpdateAccessGroupHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        UpdateAccessGroup command, AccessDbContext db, AccessStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (GroupRules.Invalid(command.Settings) is { } error) {
            return audit.Refuse(error);
        }
        var record = await db.Groups.FirstOrDefaultAsync(g => g.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            return audit.Refuse("That group no longer exists.");
        }
        var others = await db.Groups.Where(g => g.Id != command.Id).Select(g => g.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        if (others.Contains(command.Settings.Name.Trim(), StringComparer.OrdinalIgnoreCase)) {
            return audit.Refuse("Another group already has that name.");
        }
        GroupRules.Apply(record, command.Settings);
        record.UpdatedAt = store.Time.GetUtcNow();
        record.UpdatedBy = AccessChanges.Who(command.Actor);
        try {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        } catch (DbUpdateConcurrencyException) {
            return audit.Refuse("Someone else changed this group; reload and try again.");
        }
        audit.Changed(record.Name, GroupRules.Describe(record));
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        return AccessResult.Ok();
    }
}

/// <summary>
/// Removes a group and takes it off every server. Refused while it is the only group of a server, since removing it
/// would open that server to everyone.
/// </summary>
public static class DeleteAccessGroupHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        DeleteAccessGroup command, AccessDbContext db, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var record = await db.Groups.FirstOrDefaultAsync(g => g.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            audit.Unchanged();
            return AccessResult.Ok();
        }
        var servers = await db.Servers.Where(s => s.GroupIds.Contains(command.Id)).ToListAsync(cancellationToken).ConfigureAwait(false);
        if (servers.Any(s => s.GroupIds.Count == 1)) {
            return audit.Refuse("A server is limited to this group alone. Give that server another group, or open it to everyone, first.");
        }
        foreach (var server in servers) {
            server.GroupIds = [.. server.GroupIds.Where(id => id != command.Id)];
        }
        db.Groups.Remove(record);
        audit.Changed(record.Name);
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        return AccessResult.Ok();
    }
}
