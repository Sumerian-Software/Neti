using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Settings, detections and totals for the admin UI, read fresh from the database.</summary>
internal sealed class PromptSecurityQueries(
    PromptSecurityStore store, IMcpServerDirectory directory, ScanStats stats, TimeProvider time) : IPromptSecurityQueries {
    public ScannerHealth Health => stats.Health;

    public RuleTestResult TestCustomRule(CustomRuleDraft rule, string sample) {
        ArgumentNullException.ThrowIfNull(rule);
        return CustomRules.Invalid(rule) is { } error && !error.StartsWith("A built-in rule", StringComparison.Ordinal)
            ? new RuleTestResult(error, [])
            : CustomRules.Test(rule, sample ?? "");
    }

    public async ValueTask<PromptSecuritySettings> GetSettingsAsync(CancellationToken cancellationToken) {
        var now = time.GetUtcNow();
        var servers = await directory.ListAsync(cancellationToken).ConfigureAwait(false);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var settings = await db.Settings.AsNoTracking().FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false) ?? new SettingsRecord();
            var ruleSettings = await db.RuleSettings.AsNoTracking().ToDictionaryAsync(r => r.RuleId, cancellationToken).ConfigureAwait(false);
            var modes = await db.ServerModes.AsNoTracking().ToDictionaryAsync(s => s.ServerId, s => s.Mode, cancellationToken).ConfigureAwait(false);
            var allowances = await db.Allowances.AsNoTracking().Where(a => a.ExpiresAt > now).OrderBy(a => a.ExpiresAt)
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            var custom = await db.CustomRules.AsNoTracking().OrderBy(r => r.Name).ToListAsync(cancellationToken).ConfigureAwait(false);

            var rules = RuleCatalog.All.Select(d => {
                var s = ruleSettings.GetValueOrDefault(d.Id);
                return new ScanRuleInfo(d.Id, d.Name, d.Description, d.Points, s?.Enabled ?? true, s?.Severity ?? d.Severity,
                    s?.Action ?? d.Action, d.Secret);
            }).ToList();
            rules.AddRange(custom.Select(r => {
                var draft = CustomRules.ToDraft(r);
                return new ScanRuleInfo(r.Id, r.Name, r.Description ?? "", draft.Points, r.Enabled, r.Severity, r.Action, r.Secret, true, r.Kind, r.Pattern);
            }));
            var names = rules.ToDictionary(r => r.Id, r => r.Name);
            return new PromptSecuritySettings(
                settings.Mode, settings.FailMode, settings.ModeChangedAt, settings.ModeChangedBy, settings.ModeReason, rules,
                allowances.Select(a => new ScanAllowanceInfo(a.Id, a.RuleId, names.GetValueOrDefault(a.RuleId) ?? a.RuleId, a.ServerId,
                    a.ServerName, a.Match, a.ExpiresAt, a.Reason, a.CreatedBy)).ToList(),
                servers.Select(s => new ServerScanModeInfo(s.Id, s.Name, modes.TryGetValue(s.Id, out var m) ? m : null)).ToList());
        }
    }

    public async ValueTask<DetectionPage> ListDetectionsAsync(DetectionQuery query, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var detections = db.Detections.AsNoTracking().Where(d => d.At >= query.Since);
            if (query.Status is { } status) {
                detections = detections.Where(d => d.Status == status);
            }
            if (query.Outcome is { } outcome) {
                detections = detections.Where(d => d.Outcome == outcome);
            }
            if (query.RuleAction is { } ruleAction) {
                detections = detections.Where(d => d.RuleAction == ruleAction);
            }
            if (query.WouldOutcome is { } would) {
                detections = detections.Where(d => d.Mode != ScanMode.Enforce && d.RuleAction == would);
            }
            if (query.Severities is { } severities) {
                detections = detections.Where(d => severities.Contains(d.Severity));
            }
            if (query.Id is { } id) {
                detections = detections.Where(d => d.Id == id);
            }
            if (query.RuleId is { } ruleId) {
                detections = detections.Where(d => d.RuleId == ruleId);
            }
            if (query.ServerId is { } serverId) {
                detections = detections.Where(d => d.ServerId == serverId);
            }
            if (!string.IsNullOrWhiteSpace(query.Search)) {
                var search = query.Search.Trim();
                var rules = RuleCatalog.All.Where(r => r.Name.Contains(search, StringComparison.OrdinalIgnoreCase)
                    || r.Id.Contains(search, StringComparison.OrdinalIgnoreCase)).Select(r => r.Id).ToList();
                var pattern = "%" + search.Replace("\\", "\\\\", StringComparison.Ordinal)
                    .Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal) + "%";
                detections = detections.Where(d =>
                    rules.Contains(d.RuleId) || EF.Functions.ILike(d.RuleName ?? "", pattern) || EF.Functions.ILike(d.ServerName + "__" + d.Tool, pattern)
                    || EF.Functions.ILike(d.UserName ?? "", pattern) || EF.Functions.ILike(d.Subject ?? "", pattern)
                    || EF.Functions.ILike(d.ClientName ?? "", pattern) || EF.Functions.ILike(d.ClientId ?? "", pattern));
            }
            var total = await detections.CountAsync(cancellationToken).ConfigureAwait(false);
            var records = await detections.OrderByDescending(d => d.At).Skip(Math.Max(0, query.Skip)).Take(Math.Clamp(query.Take, 1, 500))
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            return new DetectionPage(records.Select(ToInfo).ToList(), total);
        }
    }

    public async ValueTask<IReadOnlyDictionary<string, int>> CountByRuleAsync(DateTimeOffset since, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            return await db.Detections.AsNoTracking().Where(d => d.At >= since).GroupBy(d => d.RuleId)
                .Select(g => new { g.Key, Count = g.Count() }).ToDictionaryAsync(g => g.Key, g => g.Count, cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask<DetectionSummary> GetSummaryAsync(DateTimeOffset since, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var counts = await db.Detections.AsNoTracking().Where(d => d.At >= since)
                .GroupBy(_ => 1)
                .Select(g => new {
                    Detections = g.Count(),
                    Open = g.Count(d => d.Status == DetectionStatus.Open),
                    Blocked = g.Count(d => d.Outcome == ScanAction.Block),
                    Redacted = g.Count(d => d.Outcome == ScanAction.Redact),
                    FalsePositives = g.Count(d => d.Status == DetectionStatus.FalsePositive),
                    WouldBlock = g.Count(d => d.Mode != ScanMode.Enforce && d.RuleAction == ScanAction.Block),
                    WouldRedact = g.Count(d => d.Mode != ScanMode.Enforce && d.RuleAction == ScanAction.Redact),
                }).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            var day = DateOnly.FromDateTime(since.UtcDateTime);
            var scanned = await db.ScanCounts.AsNoTracking().Where(c => c.Day >= day).SumAsync(c => c.Scanned, cancellationToken).ConfigureAwait(false);
            return new DetectionSummary(scanned, counts?.Detections ?? 0, counts?.Open ?? 0, counts?.Blocked ?? 0, counts?.Redacted ?? 0, counts?.FalsePositives ?? 0,
                counts?.WouldBlock ?? 0, counts?.WouldRedact ?? 0);
        }
    }

    public async ValueTask<IReadOnlyDictionary<Guid, int>> CountByServerAsync(DateTimeOffset since, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            return await db.Detections.AsNoTracking().Where(d => d.At >= since).GroupBy(d => d.ServerId)
                .Select(g => new { g.Key, Count = g.Count() }).ToDictionaryAsync(g => g.Key, g => g.Count, cancellationToken).ConfigureAwait(false);
        }
    }

    internal static DetectionInfo ToInfo(DetectionRecord d) =>
        new(d.Id, d.At, d.Subject, d.UserName, d.ClientId, d.ClientName, d.ServerId, d.ServerName, d.Tool, d.Point, d.RuleId,
            d.RuleName ?? RuleCatalog.Find(d.RuleId)?.Name ?? d.RuleId, d.Severity, d.RuleAction, d.Mode, d.Outcome, d.Excerpt, d.Match, d.Secret,
            d.Status, d.History);
}
