using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;
using Wolverine;

namespace Neti.Modules.PromptSecurity;

/// <summary>Sets the gateway mode. Weakening it needs a reason, kept with who changed it and when.</summary>
public static class SetScanModeHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        SetScanMode command, PromptSecurityStore store, IAuditWriter audit, IMessageContext messaging, TimeProvider time,
        CancellationToken cancellationToken) {
        var reason = SettingsChanges.Clean(command.Reason);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        ScanMode previous;
        await using (db.ConfigureAwait(false)) {
            var settings = await db.Settings.FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            if (settings is null) {
                settings = new SettingsRecord();
                db.Settings.Add(settings);
            }
            previous = settings.Mode;
            if (previous == command.Mode) {
                return PromptSecurityResult.Ok();
            }
            if (SettingsChanges.InvalidReason(reason, command.Mode < previous) is { } error) {
                return PromptSecurityResult.Fail(error);
            }
            settings.Mode = command.Mode;
            settings.ModeChangedAt = time.GetUtcNow();
            settings.ModeChangedBy = SettingsChanges.Who(command.Actor);
            settings.ModeReason = reason;
            try {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            } catch (DbUpdateConcurrencyException) {
                return PromptSecurityResult.Fail("Someone else changed the mode at the same time. Reload and try again.");
            }
        }
        await SettingsChanges.ChangedAsync(audit, messaging, "promptsecurity.mode.changed", command.Actor, "gateway",
            $"{previous} -> {command.Mode}" + (reason is null ? "" : $": {reason}"), cancellationToken).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
