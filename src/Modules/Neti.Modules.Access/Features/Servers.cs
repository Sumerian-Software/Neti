using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Access;

/// <summary>Sets which groups may use a server; no groups opens it to everyone who can sign in.</summary>
public static class SetServerGroupsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        SetServerGroups command, AccessStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var wanted = command.GroupIds.Distinct().ToList();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        List<string> names;
        await using (db.ConfigureAwait(false)) {
            names = await db.Groups.Where(g => wanted.Contains(g.Id)).OrderBy(g => g.Name).Select(g => g.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            if (names.Count != wanted.Count) {
                return AccessResult.Fail("One of those groups no longer exists; reload and try again.");
            }
            var record = await db.Servers.FirstOrDefaultAsync(s => s.ServerId == command.ServerId, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                record = new ServerAccessRecord { ServerId = command.ServerId };
                db.Servers.Add(record);
            } else if (record.GroupIds.Order().SequenceEqual(wanted.Order())) {
                return AccessResult.Ok();
            }
            record.GroupIds = wanted;
            record.UpdatedAt = store.Time.GetUtcNow();
            record.UpdatedBy = AccessChanges.Who(command.Actor);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await AccessChanges.ChangedAsync(audit, messaging, "access.server.groups", command.Actor, command.ServerName,
            names.Count == 0 ? "everyone" : string.Join(", ", names), cancellationToken).ConfigureAwait(false);
        return AccessResult.Ok();
    }
}

/// <summary>Sets a server's tool mode and per-tool choices.</summary>
public static class SetServerToolsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        SetServerTools command, AccessStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (!Enum.IsDefined(command.Mode) || command.Choices.Count > 2000 || command.Choices.Keys.Any(k => k.Length is 0 or > 128)) {
            return AccessResult.Fail("That tool selection isn't valid.");
        }
        var mode = command.Mode == ToolMode.Allowlist ? ToolModes.Allowlist : ToolModes.AllowAll;
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        string? previousMode;
        var on = new List<string>();
        var off = new List<string>();
        await using (db.ConfigureAwait(false)) {
            var record = await db.Servers.FirstOrDefaultAsync(s => s.ServerId == command.ServerId, cancellationToken).ConfigureAwait(false);
            previousMode = record?.ToolMode ?? ToolModes.AllowAll;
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
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        if (previousMode == mode && on.Count == 0 && off.Count == 0) {
            return AccessResult.Ok();
        }
        var reason = $"mode={(mode == ToolModes.Allowlist ? "allowlist" : "allow all")}"
            + (on.Count > 0 ? $"; on/default: {string.Join(", ", on)}" : "")
            + (off.Count > 0 ? $"; off: {string.Join(", ", off)}" : "");
        await AccessChanges.ChangedAsync(audit, messaging, "access.server.tools", command.Actor, command.ServerName, reason, cancellationToken).ConfigureAwait(false);
        return AccessResult.Ok();
    }
}

/// <summary>Reloads this node's access rules after a change on any node.</summary>
public static class AccessChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(AccessChanged message, AccessPolicy policy) => policy.Invalidate();
}
