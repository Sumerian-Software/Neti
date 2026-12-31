using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Approvals;

/// <summary>Lists notification channels, without their secrets.</summary>
public static class ListNotificationChannelsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<NotificationChannels> Handle(ListNotificationChannels query, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(store);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var rows = await db.Channels.AsNoTracking().OrderBy(c => c.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            return new NotificationChannels([.. rows.Select(ChannelRules.ToInfo)]);
        }
    }
}

/// <summary>Creates or changes a notification channel.</summary>
public static class SaveNotificationChannelHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        SaveNotificationChannel command, ApprovalsDbContext db, ApprovalsStore store, ISecretProtector protector, AuditScope audit,
        CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(audit);
        ChannelRecord? record = null;
        if (command.Id is { } id) {
            record = await db.Channels.FirstOrDefaultAsync(c => c.Id == id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return SaveApprovalSettingsHandler.Refuse(audit, "That channel no longer exists.");
            }
        }
        if (ChannelRules.Normalize(command.Draft, record, protector, out var plan) is { } error) {
            return SaveApprovalSettingsHandler.Refuse(audit, error);
        }
        var self = record?.Id ?? Guid.Empty;
        var others = await db.Channels.Where(c => c.Id != self).Select(c => c.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        if (others.Contains(plan.Name, StringComparer.OrdinalIgnoreCase)) {
            return SaveApprovalSettingsHandler.Refuse(audit, "Another channel already has that name.");
        }
        var now = store.Time.GetUtcNow();
        if (record is null) {
            record = new ChannelRecord { Id = Guid.CreateVersion7(), CreatedAt = now };
            db.Channels.Add(record);
            ChannelRules.Apply(record, plan, protector);
            Stamp(record, command, now);
            audit.Changed(record.Name, ChannelRules.Describe(record) + (plan.Secret is { Length: > 0 } ? " (secret changed)" : ""));
            return ApprovalResult.Ok();
        }
        var change = ChannelRules.Compare(record, plan, protector);
        if (change == ChannelChange.None) {
            audit.Unchanged();
            return ApprovalResult.Ok();
        }
        var before = ChannelRules.Describe(record);
        ChannelRules.Apply(record, plan, protector);
        if (change.HasFlag(ChannelChange.Delivery)) {
            record.LastSentAt = null;
            record.LastError = null;
        }
        Stamp(record, command, now);
        var after = ChannelRules.Describe(record);
        var reason = $"{before} -> {after}"
            + (change.HasFlag(ChannelChange.HiddenUrl) ? " (URL changed)" : "")
            + (change.HasFlag(ChannelChange.Secret) ? " (secret changed)" : "");
        audit.Changed(record.Name, reason);
        return ApprovalResult.Ok();
    }

    private static void Stamp(ChannelRecord record, SaveNotificationChannel command, DateTimeOffset now) {
        record.UpdatedAt = now;
        record.UpdatedBy = command.Actor.Name ?? command.Actor.Subject;
    }
}

/// <summary>Removes a notification channel.</summary>
public static class DeleteNotificationChannelHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(DeleteNotificationChannel command, ApprovalsDbContext db, AuditScope audit, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(audit);
        var record = await db.Channels.FirstOrDefaultAsync(c => c.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            return SaveApprovalSettingsHandler.Refuse(audit, "That channel no longer exists.");
        }
        db.Channels.Remove(record);
        audit.Changed(record.Name, record.Kind.ToString());
        return ApprovalResult.Ok();
    }
}

/// <summary>Sends a clearly labelled test notification through a channel now.</summary>
public static class TestNotificationChannelHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        TestNotificationChannel command, ApprovalsDbContext db, ApprovalsStore store, NotificationSender sender, ApprovalLinks links, AuditScope audit,
        CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(sender);
        ArgumentNullException.ThrowIfNull(audit);
        var record = await db.Channels.AsNoTracking().FirstOrDefaultAsync(c => c.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            return SaveApprovalSettingsHandler.Refuse(audit, "That channel no longer exists.");
        }
        var now = store.Time.GetUtcNow();
        string? error = null;
        try {
            if (record.Approvals) {
                await sender.SendAsync(record, ApprovalNotice.Test(command.Actor, links, now), cancellationToken).ConfigureAwait(false);
            }
            if (record.Detections) {
                await sender.SendAsync(record, DetectionNotice.Test(command.Actor, links, now), cancellationToken).ConfigureAwait(false);
            }
        } catch (InvalidOperationException ex) {
            error = ChannelRules.Truncate(ex.Message);
        }
        // Written directly so the result is kept even though a failed test is audited as refused, which discards tracked changes.
        await NotificationResults.RecordAsync(db, record.Id, now, error, cancellationToken).ConfigureAwait(false);
        if (error is not null) {
            audit.Refused($"test failed: {error}", record.Name);
            return ApprovalResult.Fail(error);
        }
        audit.Changed(record.Name, "test notification sent");
        return ApprovalResult.Ok();
    }
}
