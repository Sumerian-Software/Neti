using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Sets the gateway mode. Weakening it needs a reason, kept with who changed it and when.</summary>
public static class SetScanModeHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        SetScanMode command, PromptSecurityDbContext db, AuditScope audit, IMessageContext messaging, TimeProvider time,
        CancellationToken cancellationToken) {
        var reason = SettingsChanges.Clean(command.Reason);
        var stored = await db.Settings.FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        var settings = stored ?? new SettingsRecord();
        var previous = settings.Mode;
        if (previous == command.Mode) {
            audit.Unchanged();
            return PromptSecurityResult.Ok();
        }
        if (SettingsChanges.InvalidReason(reason, command.Mode < previous) is { } error) {
            return audit.Refuse(error);
        }
        if (stored is null) {
            db.Settings.Add(settings);
        }
        settings.Mode = command.Mode;
        settings.ModeChangedAt = time.GetUtcNow();
        settings.ModeChangedBy = SettingsChanges.Who(command.Actor);
        settings.ModeReason = reason;
        try {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        } catch (DbUpdateConcurrencyException) {
            return audit.Refuse("Someone else changed the mode at the same time. Reload and try again.");
        }
        audit.Changed("gateway", $"{previous} -> {command.Mode}" + (reason is null ? "" : $": {reason}"));
        await messaging.PublishAsync(new PromptSecurityChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new DetectionsChanged()).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
