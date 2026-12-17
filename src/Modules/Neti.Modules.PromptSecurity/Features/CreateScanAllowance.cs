using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>
/// Lets one rule ignore a detection's exact text on its server until the allowance expires, and marks matching open
/// detections as excepted. Credential matches can't be allowed.
/// </summary>
public static class CreateScanAllowanceHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        CreateScanAllowance command, PromptSecurityDbContext db, AuditScope audit, IMessageContext messaging, TimeProvider time,
        CancellationToken cancellationToken) {
        var reason = SettingsChanges.Clean(command.Reason);
        if (SettingsChanges.InvalidReason(reason, required: true) is { } error) {
            return audit.Refuse(error);
        }
        if (command.Days is < 1 or > 365) {
            return audit.Refuse("An exception lasts between 1 and 365 days.");
        }
        var now = time.GetUtcNow();
        var who = SettingsChanges.Who(command.Actor);
        var detection = await db.Detections.FirstOrDefaultAsync(d => d.Id == command.DetectionId, cancellationToken).ConfigureAwait(false);
        if (detection is null) {
            return audit.Refuse("That detection no longer exists.");
        }
        if (detection.Secret) {
            return audit.Refuse("Credentials can't be allowed by exception.");
        }
        db.Allowances.Add(new AllowanceRecord {
            Id = Guid.CreateVersion7(now),
            RuleId = detection.RuleId,
            ServerId = detection.ServerId,
            ServerName = detection.ServerName,
            Match = detection.Match,
            ExpiresAt = now.AddDays(command.Days),
            Reason = reason!,
            CreatedBy = who,
            CreatedAt = now,
        });
        var line = SettingsChanges.History(now, $"Exception by {who}: {reason}");
        var covered = await db.Detections.Where(d => d.RuleId == detection.RuleId && d.ServerId == detection.ServerId
                && d.Match == detection.Match && d.Status == DetectionStatus.Open)
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var match in covered.Append(detection).Distinct()) {
            match.Status = DetectionStatus.Excepted;
            match.History = [.. match.History, line];
        }
        audit.Changed($"{detection.RuleId} on {detection.ServerName}", $"{command.Days} days: {reason}");
        await messaging.PublishAsync(new PromptSecurityChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new DetectionsChanged()).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
