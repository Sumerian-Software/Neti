using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Moves detections between Open, Reviewed and False positive, adding a history line to each.</summary>
public static class SetDetectionStatusHandler {
    private const int MaxIds = 500;

    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        SetDetectionStatus command, PromptSecurityStore store, IAuditWriter audit, TimeProvider time, CancellationToken cancellationToken) {
        if (command.Status == DetectionStatus.Excepted) {
            return PromptSecurityResult.Fail("Create an exception to except a detection.");
        }
        if (command.Ids.Count is 0 or > MaxIds) {
            return PromptSecurityResult.Fail($"Select between 1 and {MaxIds} detections.");
        }
        var line = $"{SettingsChanges.Label(command.Status)} by {SettingsChanges.Who(command.Actor)} at "
            + time.GetUtcNow().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        var ids = command.Ids.Distinct().ToList();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var detections = await db.Detections.Where(d => ids.Contains(d.Id) && d.Status != command.Status).ToListAsync(cancellationToken).ConfigureAwait(false);
            foreach (var detection in detections) {
                detection.Status = command.Status;
                detection.History = [.. detection.History, line];
            }
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await SettingsChanges.AuditAsync(audit, "promptsecurity.detection.triaged", command.Actor, $"{detections.Count} detections",
                SettingsChanges.Label(command.Status), cancellationToken).ConfigureAwait(false);
        }
        return PromptSecurityResult.Ok();
    }
}
