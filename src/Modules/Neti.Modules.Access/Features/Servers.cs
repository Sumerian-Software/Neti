using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

/// <summary>Sets who may use a server: nobody, everyone who can sign in, or members of the chosen groups.</summary>
public static class SetServerGroupsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        SetServerGroups command, AccessDbContext db, AccessStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (!Enum.IsDefined(command.Audience)) {
            return audit.Refuse("Choose who may use the server.");
        }
        var wanted = command.Audience == ServerAudience.Groups ? command.GroupIds.Distinct().ToList() : [];
        if (command.Audience == ServerAudience.Groups && wanted.Count == 0) {
            return audit.Refuse("Choose at least one group, or another option.");
        }
        var names = await db.Groups.Where(g => wanted.Contains(g.Id)).OrderBy(g => g.Name).Select(g => g.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        if (names.Count != wanted.Count) {
            return audit.Refuse("One of those groups no longer exists; reload and try again.");
        }
        var record = await db.Servers.FirstOrDefaultAsync(s => s.ServerId == command.ServerId, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            record = new ServerAccessRecord { ServerId = command.ServerId };
            db.Servers.Add(record);
        } else if (record.Audience == command.Audience && record.GroupIds.Order().SequenceEqual(wanted.Order())) {
            audit.Unchanged();
            return AccessResult.Ok();
        }
        record.GroupIds = wanted;
        record.Audience = command.Audience;
        record.UpdatedAt = store.Time.GetUtcNow();
        record.UpdatedBy = AccessChanges.Who(command.Actor);
        audit.Changed(command.ServerName, command.Audience switch {
            ServerAudience.Everyone => "everyone",
            ServerAudience.Groups => string.Join(", ", names),
            _ => "nobody",
        });
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        return AccessResult.Ok();
    }
}

/// <summary>Sets a server's tool mode and per-tool choices.</summary>
public static class SetServerToolsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        SetServerTools command, AccessDbContext db, AccessStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (!Enum.IsDefined(command.Mode) || command.Choices.Count > 2000 || command.Choices.Keys.Any(k => k.Length is 0 or > 128)) {
            return audit.Refuse("That tool selection isn't valid.");
        }
        var mode = command.Mode == ToolMode.Allowlist ? ToolModes.Allowlist : ToolModes.AllowAll;
        var on = new List<string>();
        var off = new List<string>();
        var record = await db.Servers.FirstOrDefaultAsync(s => s.ServerId == command.ServerId, cancellationToken).ConfigureAwait(false);
        var previousMode = record?.ToolMode ?? ToolModes.AllowAll;
        if (record is null) {
            record = new ServerAccessRecord { ServerId = command.ServerId };
            db.Servers.Add(record);
        }
        record.ToolMode = mode;
        record.UpdatedAt = store.Time.GetUtcNow();
        record.UpdatedBy = AccessChanges.Who(command.Actor);
        var names = command.Choices.Keys.ToList();
        var tools = await db.Tools.Where(t => t.ServerId == command.ServerId && names.Contains(t.Name)).ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var tool in tools) {
            var choice = command.Choices[tool.Name];
            if (tool.Enabled != choice) {
                tool.Enabled = choice;
                (choice == false ? off : on).Add(tool.Name);
            }
        }
        if (previousMode == mode && on.Count == 0 && off.Count == 0) {
            audit.Unchanged();
            return AccessResult.Ok();
        }
        var reason = $"mode={(mode == ToolModes.Allowlist ? "allowlist" : "allow all")}"
            + (on.Count > 0 ? $"; on/default: {string.Join(", ", on)}" : "")
            + (off.Count > 0 ? $"; off: {string.Join(", ", off)}" : "");
        audit.Changed(command.ServerName, reason);
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        return AccessResult.Ok();
    }
}

/// <summary>Reloads this node's access rules after a change on any node.</summary>
public static class AccessChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static AccessRulesRefreshed Handle(AccessChanged message, AccessPolicy policy) {
        ArgumentNullException.ThrowIfNull(policy);
        policy.Invalidate();
        return new AccessRulesRefreshed();
    }
}
