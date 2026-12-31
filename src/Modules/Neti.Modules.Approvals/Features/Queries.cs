using Microsoft.EntityFrameworkCore;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Approvals;

/// <summary>Answers the admin interface's questions about approvals.</summary>
public static class ApprovalQueryHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalPage> Handle(ListApprovals query, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(store);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var rows = db.Approvals.AsNoTracking();
            if (query.States is { Count: > 0 } states) {
                rows = rows.Where(a => states.Contains(a.State));
            }
            if (!string.IsNullOrWhiteSpace(query.Search)) {
                var text = "%" + query.Search.Trim().Replace("\\", "\\\\", StringComparison.Ordinal)
                    .Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal) + "%";
                rows = rows.Where(a => EF.Functions.ILike(a.Subject!, text, "\\") || EF.Functions.ILike(a.PersonName!, text, "\\")
                    || EF.Functions.ILike(a.Client!, text, "\\") || EF.Functions.ILike(a.Server, text, "\\") || EF.Functions.ILike(a.Tool, text, "\\")
                    || EF.Functions.ILike(a.Operation!, text, "\\")
                    || EF.Functions.ILike(a.DecidedByName!, text, "\\"));
            }
            if (query.StandingOnly) {
                rows = rows.Where(a => a.StandingId != null);
            }
            if (query.Since is { } since) {
                rows = rows.Where(a => a.RequestedAt >= since);
            }
            var total = await rows.CountAsync(cancellationToken).ConfigureAwait(false);
            var page = await rows.OrderByDescending(a => a.RequestedAt).Skip(Math.Max(0, query.Skip)).Take(Math.Clamp(query.Take, 1, 200))
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            return new ApprovalPage([.. page.Select(Info)], total);
        }
    }

    /// <summary>Wolverine handler.</summary>
    public static async Task<PendingApprovalCounts> Handle(CountPendingApprovals query, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(store);
        var now = store.Time.GetUtcNow();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var waiting = await db.Approvals.Where(a => a.State == ApprovalState.Pending && a.ExpiresAt > now)
                .Select(a => new { a.Tier, a.Subject }).ToListAsync(cancellationToken).ConfigureAwait(false);
            var channels = await db.Channels.Where(c => c.Enabled).Select(c => new { c.Name, c.LastError, c.Approvals }).ToListAsync(cancellationToken).ConfigureAwait(false);
            var viewer = query.Viewer;
            return new PendingApprovalCounts(
                waiting.Count(a => a.Tier == ApprovalTier.SecondPerson && (viewer is null || a.Subject != viewer)),
                waiting.Count(a => a.Tier == ApprovalTier.Requester),
                viewer is null ? 0 : waiting.Count(a => a.Tier == ApprovalTier.SecondPerson && a.Subject == viewer),
                channels.Count(c => c.Approvals && c.LastError is null),
                [.. channels.Where(c => c.Approvals && c.LastError is not null).Select(c => c.Name)],
                [.. channels.Where(c => !c.Approvals && c.LastError is not null).Select(c => c.Name)]);
        }
    }

    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalDetail> Handle(GetApproval query, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(store);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var record = await db.Approvals.AsNoTracking().FirstOrDefaultAsync(a => a.Id == query.Id, cancellationToken).ConfigureAwait(false);
            return new ApprovalDetail(record is null ? null : Info(record));
        }
    }

    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalSettings> Handle(GetApprovalSettings query, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(store);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var s = await db.Settings.AsNoTracking().FirstOrDefaultAsync(x => x.Id == 1, cancellationToken).ConfigureAwait(false) ?? new SettingsRecord();
            var rules = await db.ToolRules.AsNoTracking().OrderBy(r => r.Server).ThenBy(r => r.Tool).ToListAsync(cancellationToken).ConfigureAwait(false);
            var conditional = await db.ConditionalRules.AsNoTracking().OrderBy(r => r.Server).ThenBy(r => r.Tool).ThenBy(r => r.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
            return new ApprovalSettings(s.Mode, s.MediumTier, s.HighTier, s.BulkMedium, s.BulkHigh, s.HoldSeconds, s.ValidHours,
                [.. rules.Select(r => new ToolRuleInfo(r.ServerId, r.Server, r.Tool, r.Rule, r.UpdatedAt, r.UpdatedBy))], s.ChangedAt, s.ChangedBy, s.UseHours,
                [.. conditional.Select(Info)]);
        }
    }

    /// <summary>Wolverine handler.</summary>
    public static async Task<StandingApprovals> Handle(ListStandingApprovals query, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(store);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = store.Time.GetUtcNow();
            var rows = await db.Standing.AsNoTracking().Where(s => s.RevokedAt == null && (s.ExpiresAt == null || s.ExpiresAt > now)).OrderByDescending(s => s.GrantedAt)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            return new StandingApprovals([.. rows.Select(s => new StandingApprovalInfo(
                s.Id, s.ServerId, s.Server, s.Tool, s.Subject, s.PersonName, s.GrantedBy, s.GrantedByName, s.GrantedAt, s.FromRequest, s.Comment, s.LastUsedAt, s.Uses,
                s.ExpiresAt, s.GroupId))]);
        }
    }

    internal static ConditionalRuleInfo Info(ConditionalRuleRecord r) => new(
        r.Id, r.ServerId, r.Server, r.Tool, r.Rule, r.Parsed, r.CoversHigh, r.FromRequest, r.UpdatedAt, r.UpdatedBy);

    internal static ApprovalInfo Info(ApprovalRecord a) => new(
        a.Id, a.RequestedAt, a.Subject, a.PersonName, a.ClientName, a.ServerId, a.Server, a.Tool, a.ArgumentsJson, a.Risk, a.Tier, a.Reasons, a.State,
        a.ExpiresAt, a.DecidedBy, a.DecidedByName, a.DecidedAt, a.Comment, a.Client, a.RevokedByName, a.RevokedAt, a.RevokeComment, a.RequesterReason, a.StandingId,
        a.Operation);
}

/// <summary>Counts what a person could still run through approvals.</summary>
public static class CountPersonApprovalsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonApprovalCounts> Handle(CountPersonApprovals query, ApprovalsDbContext db, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(store);
        var now = store.Time.GetUtcNow();
        var open = await db.Approvals.AsNoTracking()
            .Where(a => a.Subject == query.Subject && a.ExpiresAt > now && (a.State == ApprovalState.Pending || a.State == ApprovalState.Approved))
            .GroupBy(a => a.State).Select(g => new { g.Key, Count = g.Count() }).ToListAsync(cancellationToken).ConfigureAwait(false);
        var standing = await db.Standing.AsNoTracking()
            .CountAsync(s => s.Subject == query.Subject && s.GroupId == null && s.RevokedAt == null && (s.ExpiresAt == null || s.ExpiresAt > now), cancellationToken).ConfigureAwait(false);
        var rules = (await db.ConditionalRules.AsNoTracking().Where(r => r.Rule == ToolApprovalRule.Never).ToListAsync(cancellationToken).ConfigureAwait(false))
            .Count(r => r.Parsed.People.Any(p => p.Id == query.Subject));
        return new(open.FirstOrDefault(o => o.Key == ApprovalState.Pending)?.Count ?? 0, open.FirstOrDefault(o => o.Key == ApprovalState.Approved)?.Count ?? 0, standing, rules);
    }
}
