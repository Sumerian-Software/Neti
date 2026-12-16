using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;
using Wolverine;

namespace Neti.Modules.PromptSecurity;

/// <summary>Sets whether calls are refused or let through when the scanner fails.</summary>
public static class SetScanFailModeHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        SetScanFailMode command, PromptSecurityStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var reason = SettingsChanges.Clean(command.Reason);
        if (SettingsChanges.InvalidReason(reason, command.FailMode == ScanFailMode.Allow) is { } error) {
            return PromptSecurityResult.Fail(error);
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var settings = await db.Settings.FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            if (settings is null) {
                settings = new SettingsRecord();
                db.Settings.Add(settings);
            }
            if (settings.FailMode == command.FailMode) {
                return PromptSecurityResult.Ok();
            }
            settings.FailMode = command.FailMode;
            try {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            } catch (DbUpdateConcurrencyException) {
                return PromptSecurityResult.Fail("Someone else changed the settings at the same time. Reload and try again.");
            }
        }
        await SettingsChanges.ChangedAsync(audit, messaging, "promptsecurity.failmode.changed", command.Actor, "gateway",
            command.FailMode + (reason is null ? "" : $": {reason}"), cancellationToken).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
