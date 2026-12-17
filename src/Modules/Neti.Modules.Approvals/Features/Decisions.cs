using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Approvals.Contracts;
using Neti.Persistence;
using Wolverine;
using Wolverine.EntityFrameworkCore;

namespace Neti.Modules.Approvals;

/// <summary>The requester confirms or cancels their own call.</summary>
public static class ConfirmApprovalHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        ConfirmApproval command, ApprovalsStore store, ApprovalPolicy policy, IDbContextOutbox outbox, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(store);
        var now = store.Time.GetUtcNow();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var record = await db.Approvals.FirstOrDefaultAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null || record.Subject != command.Subject || record.Tier != ApprovalTier.Requester) {
                return ApprovalResult.Fail("There's no call of yours waiting for that confirmation.");
            }
            if (record.State != ApprovalState.Pending || record.ExpiresAt <= now) {
                return ApprovalResult.Fail(record.State == ApprovalState.Approved ? "That call is already confirmed." : "That request is no longer waiting.");
            }
            var (settings, rules) = await policy.CurrentAsync(cancellationToken).ConfigureAwait(false);
            if (command.Confirm && CheckToolCallHandler.TierFor(settings, rules.GetValueOrDefault((record.ServerId, record.Tool)), record.Risk) > ApprovalTier.Requester) {
                return ApprovalResult.Fail("This call now needs someone else's approval. Run it again to ask for one.");
            }
            var state = command.Confirm ? ApprovalState.Approved : ApprovalState.Denied;
            var expires = command.Confirm ? now.AddHours(settings.UseHours) : record.ExpiresAt;
            var changed = await db.Approvals.Where(a => a.Id == record.Id && a.State == ApprovalState.Pending && a.ExpiresAt > now)
                .ExecuteUpdateAsync(u => u.SetProperty(a => a.State, state).SetProperty(a => a.ExpiresAt, expires).SetProperty(a => a.DecidedBy, command.Subject)
                    .SetProperty(a => a.DecidedByName, record.PersonName).SetProperty(a => a.DecidedAt, now), cancellationToken).ConfigureAwait(false);
            if (changed != 1) {
                return ApprovalResult.Fail("That request is no longer waiting.");
            }
            record.State = state;
            db.Entry(record).State = EntityState.Unchanged;
            await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, new ApprovalDecided(record.Id, record.State), new AuditRecorded(new AuditEvent {
                Action = command.Confirm ? "approval.confirmed" : "approval.cancelled",
                Outcome = AuditOutcome.Success,
                Actor = record.Subject,
                ActorName = record.PersonName,
                Target = $"{record.Server}__{record.Tool}",
                Reason = $"request {record.Id}",
            })).ConfigureAwait(false);
            return ApprovalResult.Ok();
        }
    }
}

/// <summary>Uses an approval for the call it was granted for, once.</summary>
public static class UseApprovalHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(UseApproval command, ApprovalsStore store, IDbContextOutbox outbox, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(store);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            if (!await CheckToolCallHandler.UseAsync(db, command.Id, store.Time.GetUtcNow(), cancellationToken).ConfigureAwait(false)) {
                return ApprovalResult.Fail("That approval was already used or has expired.");
            }
            var record = await db.Approvals.AsNoTracking().FirstAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
            await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, new AuditRecorded(new AuditEvent {
                Action = "approval.used",
                Outcome = AuditOutcome.Success,
                Actor = record.Subject,
                ActorName = record.PersonName,
                Target = $"{record.Server}__{record.Tool}",
                Reason = $"request {record.Id}",
            })).ConfigureAwait(false);
            return ApprovalResult.Ok();
        }
    }
}

/// <summary>An approver approves or denies someone else's request.</summary>
public static class DecideApprovalHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        DecideApproval command, ApprovalsDbContext db, ApprovalPolicy policy, ApprovalsStore store, AuditScope audit, IMessageContext messaging,
        CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(audit);
        var now = store.Time.GetUtcNow();
        var record = await db.Approvals.FirstOrDefaultAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            return Refuse(audit, "That request no longer exists.");
        }
        var target = $"{record.Server}__{record.Tool} for {record.PersonName ?? record.Subject}";
        if (record.State != ApprovalState.Pending || record.ExpiresAt <= now) {
            return Refuse(audit, "That request is no longer waiting for a decision.", target);
        }
        if (record.Subject == command.Actor.Subject) {
            audit.Denied("nobody can approve their own request", target);
            return ApprovalResult.Fail("You can't decide your own request; another approver has to.");
        }
        if (command.Comment is { Length: > 1000 }) {
            return Refuse(audit, "Keep the comment to 1000 characters.", target);
        }
        if (!command.Approve && string.IsNullOrWhiteSpace(command.Comment)) {
            return Refuse(audit, "Say why you're denying it; the requester is shown your reason.", target);
        }
        var (settings, _) = await policy.CurrentAsync(cancellationToken).ConfigureAwait(false);
        var state = command.Approve ? ApprovalState.Approved : ApprovalState.Denied;
        var comment = string.IsNullOrWhiteSpace(command.Comment) ? null : command.Comment.Trim();
        var expires = command.Approve ? now.AddHours(settings.UseHours) : record.ExpiresAt;
        var changed = await db.Approvals.Where(a => a.Id == record.Id && a.State == ApprovalState.Pending && a.ExpiresAt > now)
            .ExecuteUpdateAsync(u => u.SetProperty(a => a.State, state).SetProperty(a => a.ExpiresAt, expires).SetProperty(a => a.DecidedBy, command.Actor.Subject)
                .SetProperty(a => a.DecidedByName, command.Actor.Name).SetProperty(a => a.DecidedAt, now).SetProperty(a => a.Comment, comment), cancellationToken)
            .ConfigureAwait(false);
        if (changed != 1) {
            return Refuse(audit, "Someone else decided it, or it expired, while you were deciding.", target);
        }
        record.State = state;
        record.Comment = comment;
        db.Entry(record).State = EntityState.Unchanged;
        audit.Changed(target, $"request {record.Id}; requester {record.Subject}, approver {command.Actor.Subject}" + (comment is null ? "" : $": {comment}"));
        await messaging.PublishAsync(new ApprovalDecided(record.Id, record.State)).ConfigureAwait(false);
        return ApprovalResult.Ok();
    }

    private static ApprovalResult Refuse(AuditScope audit, string error, string? target = null) {
        audit.Refused(error, target);
        return ApprovalResult.Fail(error);
    }
}

/// <summary>The requester withdraws a request that still waits for an approver.</summary>
public static class SubmitApprovalReasonHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(SubmitApprovalReason command, ApprovalsStore store, IDbContextOutbox outbox, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(store);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var record = await db.Approvals.FirstOrDefaultAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null || record.Subject != command.Subject || record.State != ApprovalState.Pending) {
                return ApprovalResult.Fail("That request is no longer waiting.");
            }
            List<object> messages = [new ApprovalRequested(record.Id)];
            if (CheckToolCallHandler.Plain(command.Reason)?.Trim() is { Length: > 0 } reason && record.RequesterReason is null) {
                record.RequesterReason = reason.Length > 500 ? reason[..500] : reason;
                messages.Add(new AuditRecorded(new AuditEvent {
                    Action = "approval.reason.given",
                    Outcome = AuditOutcome.Success,
                    Actor = record.Subject,
                    ActorName = record.PersonName,
                    Target = $"{record.Server}__{record.Tool}",
                    Reason = $"request {record.Id}: {record.RequesterReason}",
                }));
            }
            await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, [.. messages]).ConfigureAwait(false);
            return ApprovalResult.Ok();
        }
    }
}

public static class WithdrawApprovalHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(WithdrawApproval command, ApprovalsStore store, IDbContextOutbox outbox, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(store);
        var now = store.Time.GetUtcNow();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var record = await db.Approvals.FirstOrDefaultAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null || record.Subject != command.Subject) {
                return ApprovalResult.Fail("There's no request of yours with this link.");
            }
            if (record.State != ApprovalState.Pending || record.ExpiresAt <= now) {
                return ApprovalResult.Fail("That request is no longer waiting, so there's nothing to withdraw.");
            }
            var changed = await db.Approvals.Where(a => a.Id == record.Id && a.State == ApprovalState.Pending && a.ExpiresAt > now)
                .ExecuteUpdateAsync(u => u.SetProperty(a => a.State, ApprovalState.Withdrawn).SetProperty(a => a.DecidedBy, command.Subject)
                    .SetProperty(a => a.DecidedByName, record.PersonName).SetProperty(a => a.DecidedAt, now), cancellationToken).ConfigureAwait(false);
            if (changed != 1) {
                return ApprovalResult.Fail("That request is no longer waiting, so there's nothing to withdraw.");
            }
            record.State = ApprovalState.Withdrawn;
            db.Entry(record).State = EntityState.Unchanged;
            await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, new ApprovalDecided(record.Id, record.State), new AuditRecorded(new AuditEvent {
                Action = "approval.withdrawn",
                Outcome = AuditOutcome.Success,
                Actor = record.Subject,
                ActorName = record.PersonName,
                Target = $"{record.Server}__{record.Tool}",
                Reason = $"request {record.Id}",
            })).ConfigureAwait(false);
            return ApprovalResult.Ok();
        }
    }
}

/// <summary>An approver takes back an approval before it's used.</summary>
public static class RevokeApprovalHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        RevokeApproval command, ApprovalsDbContext db, ApprovalsStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(audit);
        var now = store.Time.GetUtcNow();
        var record = await db.Approvals.FirstOrDefaultAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            audit.Refused("That request no longer exists.");
            return ApprovalResult.Fail("That request no longer exists.");
        }
        var target = $"{record.Server}__{record.Tool} for {record.PersonName ?? record.Subject}";
        if (record.State != ApprovalState.Approved || record.ExpiresAt <= now) {
            audit.Refused("only an approval that hasn't been used can be revoked", target);
            return ApprovalResult.Fail(record.State == ApprovalState.Used ? "It has already run, so it can't be revoked." : "Only an approval that hasn't been used can be revoked.");
        }
        if (command.Comment is { Length: > 1000 }) {
            audit.Refused("comment too long", target);
            return ApprovalResult.Fail("Keep the comment to 1000 characters.");
        }
        var comment = string.IsNullOrWhiteSpace(command.Comment) ? null : command.Comment.Trim();
        var changed = await db.Approvals.Where(a => a.Id == record.Id && a.State == ApprovalState.Approved && a.ExpiresAt > now)
            .ExecuteUpdateAsync(u => u.SetProperty(a => a.State, ApprovalState.Revoked).SetProperty(a => a.RevokedBy, command.Actor.Subject)
                .SetProperty(a => a.RevokedByName, command.Actor.Name).SetProperty(a => a.RevokedAt, now).SetProperty(a => a.RevokeComment, comment), cancellationToken)
            .ConfigureAwait(false);
        if (changed != 1) {
            audit.Refused("it was used or expired while being revoked", target);
            return ApprovalResult.Fail("It ran or expired just before you revoked it, so it can no longer be revoked.");
        }
        record.State = ApprovalState.Revoked;
        db.Entry(record).State = EntityState.Unchanged;
        audit.Changed(target, $"request {record.Id}" + (comment is null ? "" : $": {comment}"));
        await messaging.PublishAsync(new ApprovalDecided(record.Id, record.State)).ConfigureAwait(false);
        return ApprovalResult.Ok();
    }
}
