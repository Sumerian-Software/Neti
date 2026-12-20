using Neti.Abstractions.Audit;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Moves detections between Open, Reviewed and False positive, adding a history line to each.</summary>
public static class SetDetectionStatusHandler {
    private const int MaxIds = 500;

    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        SetDetectionStatus command, PromptSecurityDbContext db, AuditScope audit, TimeProvider time, Wolverine.IMessageContext messaging,
        CancellationToken cancellationToken) {
        if (command.Status == DetectionStatus.Excepted) {
            return audit.Refuse("Create an exception to except a detection.");
        }
        if (command.Ids.Count is 0 or > MaxIds) {
            return audit.Refuse($"Select between 1 and {MaxIds} detections.");
        }
        var line = SettingsChanges.History(time.GetUtcNow(), $"{SettingsChanges.Label(command.Status)} by {SettingsChanges.Who(command.Actor)}");
        var ids = command.Ids.Distinct().ToList();
        var detections = await db.Detections.Where(d => ids.Contains(d.Id) && d.Status != command.Status).ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var detection in detections) {
            detection.Status = command.Status;
            detection.History = [.. detection.History, line];
        }
        audit.Changed($"{detections.Count} detections", SettingsChanges.Label(command.Status));
        await messaging.PublishAsync(new DetectionsChanged()).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
