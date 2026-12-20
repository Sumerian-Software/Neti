using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Sets whether calls are refused or let through when the scanner fails.</summary>
public static class SetScanFailModeHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        SetScanFailMode command, PromptSecurityDbContext db, AuditScope audit, IMessageContext messaging,
        CancellationToken cancellationToken) {
        var reason = SettingsChanges.Clean(command.Reason);
        if (SettingsChanges.InvalidReason(reason, command.FailMode == ScanFailMode.Allow) is { } error) {
            return audit.Refuse(error);
        }
        var stored = await db.Settings.FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        var settings = stored ?? new SettingsRecord();
        if (settings.FailMode == command.FailMode) {
            audit.Unchanged();
            return PromptSecurityResult.Ok();
        }
        if (stored is null) {
            db.Settings.Add(settings);
        }
        settings.FailMode = command.FailMode;
        try {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        } catch (DbUpdateConcurrencyException) {
            return audit.Refuse("Someone else changed the settings at the same time. Reload and try again.");
        }
        audit.Changed("gateway", command.FailMode + (reason is null ? "" : $": {reason}"));
        await messaging.PublishAsync(new PromptSecurityChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new DetectionsChanged()).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
