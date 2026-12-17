using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Access;

internal static class RoleRules {
    public static string? Invalid(RoleSettings s) {
        if (string.IsNullOrWhiteSpace(s.Name) || s.Name.Trim().Length > 60) {
            return "Give the role a name of up to 60 characters.";
        }
        if (string.Equals(s.Name.Trim(), "Owner", StringComparison.OrdinalIgnoreCase)) {
            return "Owner is reserved for the administrators named in configuration.";
        }
        if (s.Description is { Length: > 300 }) {
            return "Keep the description to 300 characters.";
        }
        if (s.Permissions.Count == 0) {
            return "Pick at least one permission.";
        }
        if (s.Permissions.FirstOrDefault(p => NetiPermissions.All.All(k => k.Name != p)) is { } unknown) {
            return $"Unknown permission \"{unknown}\".";
        }
        if (s.Subjects.Count > 1000 || s.Subjects.Any(x => string.IsNullOrWhiteSpace(x) || x.Length > 300)) {
            return "Add at most 1000 people.";
        }
        if (s.Claims.Count > 50 || s.Claims.Any(c => string.IsNullOrWhiteSpace(c.Claim) || c.Claim.Length > 200 || string.IsNullOrWhiteSpace(c.Value) || c.Value.Length > 300)) {
            return "Each claim rule needs a claim type and a value; use at most 50.";
        }
        return null;
    }

    public static void Apply(RoleRecord record, RoleSettings s) {
        record.Name = s.Name.Trim();
        record.Description = string.IsNullOrWhiteSpace(s.Description) ? null : s.Description.Trim();
        record.Permissions = [.. NetiPermissions.All.Select(p => p.Name).Where(s.Permissions.Contains)];
        record.Subjects = [.. s.Subjects.Select(x => x.Trim()).Distinct(StringComparer.Ordinal)];
        record.Claims = AccessJson.From(s.Claims.Select(c => new ClaimMatch(c.Claim.Trim(), c.Value.Trim())).Distinct());
    }

    public static string Describe(RoleRecord r) {
        var claims = AccessJson.Matches(r.Claims);
        return $"permissions: {string.Join(", ", r.Permissions)}; {r.Subjects.Count} people"
            + (claims.Count > 0 ? "; " + string.Join(", ", claims.Select(c => $"{c.Claim}={c.Value}")) : "");
    }
}

/// <summary>Adds a role.</summary>
public static class CreateRoleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        CreateRole command, AccessStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (RoleRules.Invalid(command.Settings) is { } error) {
            return AccessResult.Fail(error);
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        RoleRecord record;
        await using (db.ConfigureAwait(false)) {
            var names = await db.Roles.Select(r => r.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            if (names.Contains(command.Settings.Name.Trim(), StringComparer.OrdinalIgnoreCase)) {
                return AccessResult.Fail("Another role already has that name.");
            }
            var now = store.Time.GetUtcNow();
            var who = AccessChanges.Who(command.Actor);
            record = new RoleRecord { Id = Guid.CreateVersion7(), CreatedAt = now, CreatedBy = who, UpdatedAt = now, UpdatedBy = who };
            RoleRules.Apply(record, command.Settings);
            db.Roles.Add(record);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await AccessChanges.ChangedAsync(audit, messaging, "access.role.created", command.Actor, record.Name, RoleRules.Describe(record), cancellationToken)
            .ConfigureAwait(false);
        return AccessResult.Ok();
    }
}

/// <summary>Changes a role; holders gain or lose its permissions within seconds, in open sessions too.</summary>
public static class UpdateRoleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        UpdateRole command, AccessStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (RoleRules.Invalid(command.Settings) is { } error) {
            return AccessResult.Fail(error);
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        RoleRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.Roles.FirstOrDefaultAsync(r => r.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return AccessResult.Fail("That role no longer exists.");
            }
            var others = await db.Roles.Where(r => r.Id != command.Id).Select(r => r.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            if (others.Contains(command.Settings.Name.Trim(), StringComparer.OrdinalIgnoreCase)) {
                return AccessResult.Fail("Another role already has that name.");
            }
            RoleRules.Apply(record, command.Settings);
            record.UpdatedAt = store.Time.GetUtcNow();
            record.UpdatedBy = AccessChanges.Who(command.Actor);
            try {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            } catch (DbUpdateConcurrencyException) {
                return AccessResult.Fail("Someone else changed this role; reload and try again.");
            }
        }
        await AccessChanges.ChangedAsync(audit, messaging, "access.role.changed", command.Actor, record.Name, RoleRules.Describe(record), cancellationToken)
            .ConfigureAwait(false);
        return AccessResult.Ok();
    }
}

/// <summary>Removes a role; its holders lose its permissions within seconds.</summary>
public static class DeleteRoleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        DeleteRole command, AccessStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        RoleRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.Roles.FirstOrDefaultAsync(r => r.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return AccessResult.Ok();
            }
            db.Roles.Remove(record);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await AccessChanges.ChangedAsync(audit, messaging, "access.role.deleted", command.Actor, record.Name, null, cancellationToken).ConfigureAwait(false);
        return AccessResult.Ok();
    }
}
