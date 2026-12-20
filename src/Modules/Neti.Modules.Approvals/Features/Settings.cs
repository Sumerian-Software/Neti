using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Approvals.Contracts;
using Wolverine;

namespace Neti.Modules.Approvals;

/// <summary>Changes the approval policy.</summary>
public static class SaveApprovalSettingsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        SaveApprovalSettings command, ApprovalsDbContext db, ApprovalsStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(audit);
        if (!Enum.IsDefined(command.Mode) || !Enum.IsDefined(command.MediumTier) || !Enum.IsDefined(command.HighTier)) {
            return Refuse(audit, "Choose a mode and who approves each level.");
        }
        if (command.BulkMedium is < 2 or > 10_000 || command.BulkHigh < command.BulkMedium || command.BulkHigh > 100_000) {
            return Refuse(audit, "Bulk thresholds must be between 2 and 100000, and the high one at least the medium one.");
        }
        if (command.HoldSeconds is < 0 or > 600 || command.ValidHours is < 1 or > 168 || command.UseHours is < 1 or > 24) {
            return Refuse(audit, "Hold calls for 0 to 600 seconds, let requests wait 1 to 168 hours for a decision, and let approvals be used within 1 to 24 hours.");
        }
        var s = await db.Settings.FirstOrDefaultAsync(x => x.Id == 1, cancellationToken).ConfigureAwait(false);
        if (s is null) {
            s = new SettingsRecord();
            db.Settings.Add(s);
        }
        var before = Describe(s);
        (s.Mode, s.MediumTier, s.HighTier, s.BulkMedium, s.BulkHigh, s.HoldSeconds, s.ValidHours, s.UseHours) =
            (command.Mode, command.MediumTier, command.HighTier, command.BulkMedium, command.BulkHigh, command.HoldSeconds, command.ValidHours, command.UseHours);
        if (Describe(s) == before) {
            audit.Unchanged();
            return ApprovalResult.Ok();
        }
        s.ChangedAt = store.Time.GetUtcNow();
        s.ChangedBy = command.Actor.Name ?? command.Actor.Subject;
        audit.Changed("policy", $"{before} -> {Describe(s)}");
        await messaging.PublishAsync(new ApprovalSettingsChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new ApprovalChanged(Guid.Empty)).ConfigureAwait(false);
        return ApprovalResult.Ok();
    }

    private static string Describe(SettingsRecord s) =>
        $"mode={s.Mode} medium={s.MediumTier} high={s.HighTier} bulk={s.BulkMedium}/{s.BulkHigh} hold={s.HoldSeconds}s valid={s.ValidHours}h use={s.UseHours}h";

    internal static ApprovalResult Refuse(AuditScope audit, string error) {
        audit.Refused(error);
        return ApprovalResult.Fail(error);
    }
}

/// <summary>Sets or clears one tool's approval rule.</summary>
public static class SetToolApprovalRuleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        SetToolApprovalRule command, ApprovalsDbContext db, ApprovalsStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(audit);
        if (!Enum.IsDefined(command.Rule) || string.IsNullOrWhiteSpace(command.Tool) || command.Tool.Length > 128) {
            return SaveApprovalSettingsHandler.Refuse(audit, "Choose a tool and a rule.");
        }
        var record = await db.ToolRules.FirstOrDefaultAsync(r => r.ServerId == command.ServerId && r.Tool == command.Tool, cancellationToken).ConfigureAwait(false);
        if (command.Rule == ToolApprovalRule.Assess) {
            if (record is null) {
                audit.Unchanged();
                return ApprovalResult.Ok();
            }
            db.ToolRules.Remove(record);
        } else {
            if (record is null) {
                record = new ToolRuleRecord { ServerId = command.ServerId, Tool = command.Tool };
                db.ToolRules.Add(record);
            } else if (record.Rule == command.Rule) {
                audit.Unchanged();
                return ApprovalResult.Ok();
            }
            record.Server = command.Server;
            record.Rule = command.Rule;
            record.UpdatedAt = store.Time.GetUtcNow();
            record.UpdatedBy = command.Actor.Name ?? command.Actor.Subject;
        }
        audit.Changed($"{command.Server}__{command.Tool}", command.Rule.ToString());
        await messaging.PublishAsync(new ApprovalSettingsChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new ApprovalChanged(Guid.Empty)).ConfigureAwait(false);
        return ApprovalResult.Ok();
    }
}
