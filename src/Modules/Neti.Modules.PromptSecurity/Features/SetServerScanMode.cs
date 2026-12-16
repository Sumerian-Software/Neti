using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Modules.Registry.Contracts;
using Wolverine;

namespace Neti.Modules.PromptSecurity;

/// <summary>Sets or clears a server's own mode. Weakening its effective mode needs a reason.</summary>
public static class SetServerScanModeHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        SetServerScanMode command, PromptSecurityStore store, IMcpServerDirectory directory, IAuditWriter audit, IMessageContext messaging,
        TimeProvider time, CancellationToken cancellationToken) {
        var server = (await directory.ListAsync(cancellationToken).ConfigureAwait(false)).FirstOrDefault(s => s.Id == command.ServerId);
        if (server is null) {
            return PromptSecurityResult.Fail("That server no longer exists.");
        }
        var reason = SettingsChanges.Clean(command.Reason);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        ScanMode before;
        ScanMode after;
        await using (db.ConfigureAwait(false)) {
            var gateway = (await db.Settings.AsNoTracking().FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false) ?? new SettingsRecord()).Mode;
            var record = await db.ServerModes.FirstOrDefaultAsync(s => s.ServerId == server.Id, cancellationToken).ConfigureAwait(false);
            before = record?.Mode ?? gateway;
            after = command.Mode ?? gateway;
            if (SettingsChanges.InvalidReason(reason, after < before) is { } error) {
                return PromptSecurityResult.Fail(error);
            }
            if (command.Mode is null) {
                if (record is null) {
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
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await SettingsChanges.ChangedAsync(audit, messaging, "promptsecurity.server_mode.changed", command.Actor, server.Name,
            $"{before} -> {(command.Mode is null ? $"gateway ({after})" : after.ToString())}" + (reason is null ? "" : $": {reason}"),
            cancellationToken).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
