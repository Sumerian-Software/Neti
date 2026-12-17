using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Sets or clears a server's own mode. Weakening its effective mode needs a reason.</summary>
public static class SetServerScanModeHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        SetServerScanMode command, PromptSecurityDbContext db, RegistryServers directory, AuditScope audit, IMessageContext messaging,
        TimeProvider time, CancellationToken cancellationToken) {
        var server = (await directory.ListAsync(cancellationToken).ConfigureAwait(false)).FirstOrDefault(s => s.Id == command.ServerId);
        if (server is null) {
            return audit.Refuse("That server no longer exists.");
        }
        var reason = SettingsChanges.Clean(command.Reason);
        var gateway = (await db.Settings.AsNoTracking().FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false) ?? new SettingsRecord()).Mode;
        var record = await db.ServerModes.FirstOrDefaultAsync(s => s.ServerId == server.Id, cancellationToken).ConfigureAwait(false);
        var before = record?.Mode ?? gateway;
        var after = command.Mode ?? gateway;
        if (SettingsChanges.InvalidReason(reason, after < before) is { } error) {
            return audit.Refuse(error);
        }
        if (command.Mode is null) {
            if (record is null) {
                audit.Unchanged();
                return PromptSecurityResult.Ok();
            }
            db.ServerModes.Remove(record);
        } else {
            if (record is null) {
                record = new ServerModeRecord { ServerId = server.Id };
                db.ServerModes.Add(record);
            }
            record.ServerName = server.Name;
            record.Mode = command.Mode.Value;
            record.UpdatedAt = time.GetUtcNow();
            record.UpdatedBy = SettingsChanges.Who(command.Actor);
        }
        audit.Changed(server.Name,
            $"{before} -> {(command.Mode is null ? $"gateway ({after})" : after.ToString())}" + (reason is null ? "" : $": {reason}"));
        await messaging.PublishAsync(new PromptSecurityChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new DetectionsChanged()).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
