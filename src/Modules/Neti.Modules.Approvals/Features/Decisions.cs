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
        ConfirmApproval command, ApprovalsStore store, ApprovalPolicy policy, ApprovalTiers tiers, IDbContextOutbox outbox, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(tiers);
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
            var current = await policy.CurrentAsync(cancellationToken).ConfigureAwait(false);
            var settings = current.Settings;
            var groups = command.Confirm && current.ChecksGroups(record.ServerId, record.Tool)
                ? await tiers.GroupsOfAsync(record.Subject, cancellationToken).ConfigureAwait(false) : [];
            var match = current.RuleFor(record.ServerId, record.Tool, record.Risk, ToolOperation.FromStored(record.Operation), record.Subject, groups, record.ArgumentsJson);
            if (command.Confirm && await tiers.ForAsync(settings, match, record.Risk, record.Subject, cancellationToken)
                    .ConfigureAwait(false) > ApprovalTier.Requester) {
                return ApprovalResult.Fail("This call now needs someone else's approval. Run it again to ask for one.");
            }
            var state = command.Confirm ? ApprovalState.Approved : ApprovalState.Withdrawn;
            var expires = command.Confirm ? now.AddHours(settings.UseHours) : record.ExpiresAt;
            var changed = await db.Approvals.Where(a => a.Id == record.Id && a.State == ApprovalState.Pending && a.ExpiresAt > now)
                .ExecuteUpdateAsync(u => u.SetProperty(a => a.State, state).SetProperty(a => a.ExpiresAt, expires).SetProperty(a => a.DecidedBy, command.Subject)
                    .SetProperty(a => a.DecidedByName, record.PersonName).SetProperty(a => a.DecidedAt, now), cancellationToken).ConfigureAwait(false);
            if (changed != 1) {
                return ApprovalResult.Fail("That request is no longer waiting.");
            }
            db.Entry(record).State = EntityState.Detached;
            await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, new ApprovalDecided(record.Id, state), new ApprovalChanged(record.Id), new AuditRecorded(new AuditEvent {
                Action = command.Confirm ? "approval.confirmed" : "approval.cancelled",
                Outcome = AuditOutcome.Success,
                Actor = record.Subject,
                ActorName = record.PersonName,
                Target = record.QualifiedTool,
                Reason = $"request {record.Id}{(record.Risk == RiskLevel.High ? "; high risk" : "")}",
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
                Target = record.QualifiedTool,
                Reason = $"request {record.Id}",
            }), new ApprovalChanged(record.Id)).ConfigureAwait(false);
            return ApprovalResult.Ok();
        }
    }
}

/// <summary>Makes a used approval usable again until it expires. Calls covered by a standing approval need nothing back.</summary>
public static class ReturnApprovalHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(ReturnApproval command, ApprovalsStore store, IDbContextOutbox outbox, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(store);
        var now = store.Time.GetUtcNow();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var returned = await db.Approvals
                .Where(a => a.Id == command.Id && a.State == ApprovalState.Used && a.StandingId == null && a.ExpiresAt > now)
                .ExecuteUpdateAsync(u => u.SetProperty(a => a.State, ApprovalState.Approved).SetProperty(a => a.UsedAt, (DateTimeOffset?)null), cancellationToken)
                .ConfigureAwait(false);
            if (returned == 0) {
                return ApprovalResult.Fail("That approval can't be used again.");
            }
            var record = await db.Approvals.AsNoTracking().FirstAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
            await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, new AuditRecorded(new AuditEvent {
                Action = "approval.returned",
                Outcome = AuditOutcome.Success,
                Actor = record.Subject,
                ActorName = record.PersonName,
                Target = record.QualifiedTool,
                Reason = $"request {record.Id}: the server asked the person a question first",
            }), new ApprovalChanged(record.Id)).ConfigureAwait(false);
            return ApprovalResult.Ok();
        }
    }
}

/// <summary>An approver approves or denies someone else's request.</summary>
public static class DecideApprovalHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        DecideApproval command, ApprovalsDbContext db, ApprovalPolicy policy, ApprovalTiers tiers, ApprovalsStore store, AuditScope audit, IMessageContext messaging,
        CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(audit);
        var now = store.Time.GetUtcNow();
        var record = await db.Approvals.FirstOrDefaultAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            return Refuse(audit, "That request no longer exists.");
        }
        var target = $"{record.QualifiedTool} for {record.PersonName ?? record.Subject}";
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
        if (command.Approve && command.Scope != ApprovalScope.Once && record.Risk == RiskLevel.High) {
            return Refuse(audit, "A high-risk call can only be approved once.", target);
        }
        if (command.Approve && command.Scope != ApprovalScope.Once && record.Operation is "") {
            return Refuse(audit, "Neti can't tell which operation this call runs, so it can only be approved once.", target);
        }
        if (command.Approve && command.Scope != ApprovalScope.Once && SecondPersonReasons.Any(record.Reasons)) {
            return Refuse(audit, "A rule always needs a second person for calls like this, so it can only be approved once.", target);
        }
        if (command.StandingDays is < 1 or > 365) {
            return Refuse(audit, "A standing approval lasts 1 to 365 days, or until revoked.", target);
        }
        if (!command.Approve && string.IsNullOrWhiteSpace(command.Comment)) {
            return Refuse(audit, "Say why you're denying it; the requester is shown your reason.", target);
        }
        if (command.Approve && command.Scope != ApprovalScope.Once && string.IsNullOrWhiteSpace(command.Comment)) {
            return Refuse(audit, "Say why this can run without asking; it's recorded with the approval.", target);
        }
        string? group = null;
        if (command.Approve && command.Scope == ApprovalScope.AlwaysForGroup) {
            group = command.GroupId is { } id ? await tiers.GroupNameAsync(id, cancellationToken).ConfigureAwait(false) : null;
            if (group is null) {
                return Refuse(audit, "Choose a group that still exists.", target);
            }
        }
        var settings = (await policy.CurrentAsync(cancellationToken).ConfigureAwait(false)).Settings;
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
        db.Entry(record).State = EntityState.Detached;
        var reach = "";
        var granted = false;
        if (command.Approve && command.Scope != ApprovalScope.Once) {
            var subject = command.Scope switch {
                ApprovalScope.AlwaysForPerson => record.Subject,
                ApprovalScope.AlwaysForGroup => $"group:{command.GroupId}",
                _ => null,
            };
            var label = ToolLabels.Label(record.Tool, record.Operation);
            if (!await db.Standing.AnyAsync(x => x.RevokedAt == null && (x.ExpiresAt == null || x.ExpiresAt > now) && x.ServerId == record.ServerId && (x.Tool == record.Tool || x.Tool == label)
                    && x.Subject == subject,
                    cancellationToken).ConfigureAwait(false)) {
                db.Standing.Add(new StandingApprovalRecord {
                    Id = Guid.CreateVersion7(),
                    ServerId = record.ServerId,
                    Server = record.Server,
                    Tool = label,
                    Subject = subject,
                    GroupId = group is null ? null : command.GroupId,
                    PersonName = subject is null ? null : group ?? record.PersonName,
                    GrantedBy = command.Actor.Subject,
                    GrantedByName = command.Actor.Name,
                    GrantedAt = now,
                    FromRequest = record.Id,
                    Comment = comment,
                    ExpiresAt = command.StandingDays is { } days ? now.AddDays(days) : null,
                });
                granted = true;
            }
            reach = (group is not null ? $"; always, for the group {group}" : subject is null ? "; always, for everyone" : $"; always, for {record.PersonName ?? record.Subject}")
                + (command.StandingDays is { } d ? $", for {d} days" : ", until revoked");
        }
        audit.Changed(target, $"request {record.Id}; requester {record.Subject}, approver {command.Actor.Subject}{reach}" + (comment is null ? "" : $": {comment}"));
        if (granted) {
            await messaging.PublishAsync(new AuditRecorded(new AuditEvent {
                Action = "approval.standing.granted",
                Outcome = AuditOutcome.Success,
                Actor = command.Actor.Subject,
                ActorName = command.Actor.Name,
                Target = record.QualifiedTool,
                Reason = $"from request {record.Id}{reach}" + (comment is null ? "" : $": {comment}"),
            })).ConfigureAwait(false);
        }
        await messaging.PublishAsync(new ApprovalDecided(record.Id, state)).ConfigureAwait(false);
        await messaging.PublishAsync(new ApprovalChanged(record.Id)).ConfigureAwait(false);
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
            List<object> messages = [new ApprovalRequested(record.Id), new ApprovalChanged(record.Id)];
            if (CheckToolCallHandler.Plain(command.Reason)?.Trim() is { Length: > 0 } reason && record.RequesterReason is null) {
                record.RequesterReason = reason.Length > 500 ? reason[..500] : reason;
                messages.Add(new AuditRecorded(new AuditEvent {
                    Action = "approval.reason.given",
                    Outcome = AuditOutcome.Success,
                    Actor = record.Subject,
                    ActorName = record.PersonName,
                    Target = record.QualifiedTool,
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
            db.Entry(record).State = EntityState.Detached;
            await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, new ApprovalDecided(record.Id, ApprovalState.Withdrawn), new ApprovalChanged(record.Id), new AuditRecorded(new AuditEvent {
                Action = "approval.withdrawn",
                Outcome = AuditOutcome.Success,
                Actor = record.Subject,
                ActorName = record.PersonName,
                Target = record.QualifiedTool,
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
        var target = $"{record.QualifiedTool} for {record.PersonName ?? record.Subject}";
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
        db.Entry(record).State = EntityState.Detached;
        audit.Changed(target, $"request {record.Id}" + (comment is null ? "" : $": {comment}"));
        await messaging.PublishAsync(new ApprovalDecided(record.Id, ApprovalState.Revoked)).ConfigureAwait(false);
        await messaging.PublishAsync(new ApprovalChanged(record.Id)).ConfigureAwait(false);
        return ApprovalResult.Ok();
    }
}

/// <summary>An approver ends a standing approval.</summary>
public static class RevokeStandingApprovalHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        RevokeStandingApproval command, ApprovalsDbContext db, ApprovalsStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(messaging);
        var record = await db.Standing.FirstOrDefaultAsync(s => s.Id == command.Id && s.RevokedAt == null, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            audit.Refused("That standing approval was already revoked.");
            return ApprovalResult.Fail("That standing approval was already revoked.");
        }
        var target = $"{record.Server}__{record.Tool} for {(record.GroupId is not null ? $"the group {record.PersonName}" : record.Subject is null ? "everyone" : record.PersonName ?? record.Subject)}";
        if ((record.GroupId is not null || record.Subject is null) != command.Shared) {
            audit.Refused("the standing approval changed", target);
            return ApprovalResult.Fail("That standing approval changed. Reload and try again.");
        }
        record.RevokedAt = store.Time.GetUtcNow();
        record.RevokedBy = command.Actor.Subject;
        audit.Changed(target, $"standing {record.Id}, granted {record.GrantedAt:yyyy-MM-dd} by {record.GrantedByName ?? record.GrantedBy}, used {record.Uses} times");
        await messaging.PublishAsync(new ApprovalChanged(Guid.Empty)).ConfigureAwait(false);
        return ApprovalResult.Ok();
    }
}

/// <summary>Takes back a denial its approver made moments ago, so the request waits for a decision again.</summary>
public static class ReopenApprovalHandler {
    private static readonly TimeSpan Window = TimeSpan.FromSeconds(10);

    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        ReopenApproval command, ApprovalsDbContext db, ApprovalsStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(messaging);
        var now = store.Time.GetUtcNow();
        var record = await db.Approvals.AsNoTracking().FirstOrDefaultAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
        var target = record is null ? null : $"{record.QualifiedTool} for {record.PersonName ?? record.Subject}";
        var since = now - Window;
        var changed = await db.Approvals.Where(a => a.Id == command.Id && a.State == ApprovalState.Denied && a.DecidedBy == command.Actor.Subject
                && a.DecidedAt > since && a.ExpiresAt > now)
            .ExecuteUpdateAsync(u => u.SetProperty(a => a.State, ApprovalState.Pending).SetProperty(a => a.DecidedBy, (string?)null)
                .SetProperty(a => a.DecidedByName, (string?)null).SetProperty(a => a.DecidedAt, (DateTimeOffset?)null).SetProperty(a => a.Comment, (string?)null),
                cancellationToken).ConfigureAwait(false);
        if (changed != 1) {
            audit.Refused("too late to undo the denial", target);
            return ApprovalResult.Fail("It's too late to undo that denial.");
        }
        audit.Changed(target ?? command.Id.ToString(), $"request {command.Id}: denial undone");
        await messaging.PublishAsync(new ApprovalChanged(command.Id)).ConfigureAwait(false);
        return ApprovalResult.Ok();
    }
}

/// <summary>Ends everything a person could still run through approvals, for offboarding.</summary>
public static class RevokePersonApprovalsHandler {
    private const string Reason = "Their access to Neti was revoked.";

    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonApprovalsRevoked> Handle(
        RevokePersonApprovals command, ApprovalsDbContext db, ApprovalsStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(messaging);
        var now = store.Time.GetUtcNow();
        var open = await db.Approvals.AsNoTracking()
            .Where(a => a.Subject == command.Subject && (a.State == ApprovalState.Pending || a.State == ApprovalState.Approved) && a.ExpiresAt > now)
            .Select(a => a.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
        var requests = await db.Approvals.Where(a => open.Contains(a.Id) && (a.State == ApprovalState.Pending || a.State == ApprovalState.Approved))
            .ExecuteUpdateAsync(u => u.SetProperty(a => a.State, ApprovalState.Revoked).SetProperty(a => a.RevokedBy, command.Actor.Subject)
                .SetProperty(a => a.RevokedByName, command.Actor.Name).SetProperty(a => a.RevokedAt, now).SetProperty(a => a.RevokeComment, Reason), cancellationToken)
            .ConfigureAwait(false);
        var standing = await db.Standing.Where(s => s.Subject == command.Subject && s.GroupId == null && s.RevokedAt == null)
            .ExecuteUpdateAsync(u => u.SetProperty(s => s.RevokedAt, now).SetProperty(s => s.RevokedBy, command.Actor.Subject), cancellationToken)
            .ConfigureAwait(false);
        var rules = (await db.ConditionalRules.Where(r => r.Rule == ToolApprovalRule.Never).ToListAsync(cancellationToken).ConfigureAwait(false))
            .Where(r => r.Parsed.People.Any(p => p.Id == command.Subject)).ToList();
        foreach (var rule in rules) {
            var conditions = rule.Parsed;
            List<RuleSubject> left = [.. conditions.People.Where(p => p.Id != command.Subject)];
            // With nobody left the rule would cover everyone.
            if (left.Count == 0 && conditions.Groups.Count == 0) {
                db.ConditionalRules.Remove(rule);
            } else {
                rule.Conditions = System.Text.Json.JsonSerializer.Serialize(conditions with { People = left });
            }
        }
        if (rules.Count > 0) {
            await messaging.PublishAsync(new ApprovalSettingsChanged()).ConfigureAwait(false);
        }
        foreach (var id in open) {
            await messaging.PublishAsync(new ApprovalDecided(id, ApprovalState.Revoked)).ConfigureAwait(false);
        }
        await messaging.PublishAsync(new ApprovalChanged(Guid.Empty)).ConfigureAwait(false);
        audit.Changed(command.Subject, $"{requests} open requests ended, {standing} standing approvals revoked, taken out of {rules.Count} rules that never ask");
        return new(requests, standing, rules.Count);
    }
}
