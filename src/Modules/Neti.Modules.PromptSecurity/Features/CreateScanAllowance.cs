using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;
using Wolverine;

namespace Neti.Modules.PromptSecurity;

/// <summary>
/// Lets one rule ignore a detection's exact text on its server until the allowance expires, and marks matching open
/// detections as excepted. Credential matches can't be allowed.
/// </summary>
public static class CreateScanAllowanceHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        CreateScanAllowance command, PromptSecurityStore store, IAuditWriter audit, IMessageContext messaging, TimeProvider time,
        CancellationToken cancellationToken) {
        var reason = SettingsChanges.Clean(command.Reason);
        if (SettingsChanges.InvalidReason(reason, required: true) is { } error) {
            return PromptSecurityResult.Fail(error);
        }
        if (command.Days is < 1 or > 365) {
            return PromptSecurityResult.Fail("An exception lasts between 1 and 365 days.");
        }
        var now = time.GetUtcNow();
        var who = SettingsChanges.Who(command.Actor);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        DetectionRecord? detection;
        await using (db.ConfigureAwait(false)) {
            detection = await db.Detections.FirstOrDefaultAsync(d => d.Id == command.DetectionId, cancellationToken).ConfigureAwait(false);
            if (detection is null) {
                return PromptSecurityResult.Fail("That detection no longer exists.");
            }
            if (detection.Secret) {
                return PromptSecurityResult.Fail("Credentials can't be allowed by exception.");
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
            var line = $"Exception by {who} at {now.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture)}: {reason}";
            var covered = await db.Detections.Where(d => d.RuleId == detection.RuleId && d.ServerId == detection.ServerId
                    && d.Match == detection.Match && d.Status == DetectionStatus.Open)
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            foreach (var match in covered.Append(detection).Distinct()) {
                match.Status = DetectionStatus.Excepted;
                match.History = [.. match.History, line];
            }
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await SettingsChanges.ChangedAsync(audit, messaging, "promptsecurity.allowance.created", command.Actor,
            $"{detection.RuleId} on {detection.ServerName}", $"{command.Days} days: {reason}", cancellationToken).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
