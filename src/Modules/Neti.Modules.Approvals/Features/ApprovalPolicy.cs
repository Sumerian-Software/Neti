using System.Collections.Frozen;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Approvals;

/// <summary>
/// The approval policy and per-tool rules, held in memory and reloaded when they change on any node, or every minute.
/// Public only so Wolverine's generated handlers can take it.
/// </summary>
public sealed class ApprovalPolicy : IDisposable {
    private static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(1);
    private readonly IDbContextFactory<ApprovalsDbContext> _databases;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _reload = new(1, 1);
    private volatile LoadedPolicy? _loaded;
    private volatile bool _stale = true;

    internal ApprovalPolicy(IDbContextFactory<ApprovalsDbContext> databases, TimeProvider time) {
        _databases = databases;
        _time = time;
    }

    /// <inheritdoc />
    public void Dispose() => _reload.Dispose();

    internal void Invalidate() => _stale = true;

    internal async ValueTask<LoadedPolicy> CurrentAsync(CancellationToken ct) {
        var loaded = _loaded;
        if (loaded is not null && !_stale && _time.GetUtcNow() - loaded.At < MaxAge) {
            return loaded;
        }
        await _reload.WaitAsync(ct).ConfigureAwait(false);
        try {
            loaded = _loaded;
            if (loaded is null || _stale || _time.GetUtcNow() - loaded.At >= MaxAge) {
                _stale = false;
                try {
                    var db = await _databases.CreateDbContextAsync(ct).ConfigureAwait(false);
                    await using (db.ConfigureAwait(false)) {
                        var settings = await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Id == 1, ct).ConfigureAwait(false) ?? new SettingsRecord();
                        var rules = await db.ToolRules.AsNoTracking().ToListAsync(ct).ConfigureAwait(false);
                        var conditional = await db.ConditionalRules.AsNoTracking().ToListAsync(ct).ConfigureAwait(false);
                        loaded = new LoadedPolicy(_time.GetUtcNow(), settings, rules.ToFrozenDictionary(r => (r.ServerId, r.Tool), r => r.Rule),
                            conditional.Select(ApprovalQueryHandler.Info).GroupBy(r => (r.ServerId, r.Tool)).ToFrozenDictionary(g => g.Key, g => g.ToArray()));
                    }
                } catch (Exception) when (_loaded is not null && !ct.IsCancellationRequested) {
                    loaded = _loaded;
                }
                _loaded = loaded;
            }
            return loaded!;
        } finally {
            _reload.Release();
        }
    }
}

/// <summary>The policy and rules as they were last loaded.</summary>
internal sealed record LoadedPolicy(
    DateTimeOffset At, SettingsRecord Settings, FrozenDictionary<(Guid, string), ToolApprovalRule> Rules,
    FrozenDictionary<(Guid, string), ConditionalRuleInfo[]> Conditional) {
    /// <summary>The rule for a call: the strictest whose conditions match, otherwise the tool's own.</summary>
    public RuleMatch RuleFor(
        Guid serverId, string tool, RiskLevel risk, ToolOperation? operation, string? subject, IReadOnlyList<Guid> groups, string argumentsJson) {
        var whole = Rules.GetValueOrDefault((serverId, tool));
        if (!Conditional.TryGetValue((serverId, tool), out var rules)) {
            return new(whole);
        }
        var arguments = RuleMatcher.Parse(argumentsJson);
        ToolApprovalRule Strictest(bool loosely) =>
            rules.Where(r => RuleMatcher.Matches(r, risk, operation, subject, groups, arguments, loosely)).Select(r => r.Rule).DefaultIfEmpty().Max();
        var loose = Strictest(loosely: true);
        if (loose == ToolApprovalRule.AlwaysConfirm && Strictest(loosely: false) != loose) {
            // Asking only the requester can be less than the policy wants, so an unclear match may not lower it.
            return whole > loose ? new(whole) : new(loose, Conditional: true, AtLeast: whole == ToolApprovalRule.Assess);
        }
        return loose == ToolApprovalRule.Assess ? new(whole) : new(loose, Conditional: true);
    }

    public bool ChecksGroups(Guid serverId, string tool) =>
        Conditional.TryGetValue((serverId, tool), out var rules) && rules.Any(r => r.Conditions.Groups.Count > 0);
}

/// <summary>Reloads this node's approval policy after a change on any node.</summary>
public static class ApprovalSettingsChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(ApprovalSettingsChanged message, ApprovalPolicy policy) {
        ArgumentNullException.ThrowIfNull(policy);
        policy.Invalidate();
    }
}

/// <summary>The rule that applies to a call. With <c>AtLeast</c>, the assessment can still ask for more.</summary>
internal readonly record struct RuleMatch(ToolApprovalRule Rule, bool Conditional = false, bool AtLeast = false);
