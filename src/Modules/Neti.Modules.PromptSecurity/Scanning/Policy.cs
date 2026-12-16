using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

internal sealed record ActiveRule(RuleDefinition Definition, Risk Severity, ScanAction Action);

/// <summary>Everything a scan needs, loaded once and swapped whole when settings change.</summary>
internal sealed class Policy {
    private readonly Dictionary<Guid, ScanMode> _serverModes;
    private readonly HashSet<(string RuleId, Guid ServerId, string Match)> _allowed;

    public Policy(ScanMode mode, ScanFailMode failMode, IReadOnlyList<ActiveRule> rules, Dictionary<Guid, ScanMode> serverModes,
        HashSet<(string, Guid, string)> allowed, DateTimeOffset loadedAt) {
        Mode = mode;
        FailMode = failMode;
        Rules = rules;
        _serverModes = serverModes;
        _allowed = allowed;
        LoadedAt = loadedAt;
    }

    public ScanMode Mode { get; }

    public ScanFailMode FailMode { get; }

    public IReadOnlyList<ActiveRule> Rules { get; }

    public DateTimeOffset LoadedAt { get; }

    public ScanMode ModeFor(Guid serverId) => _serverModes.TryGetValue(serverId, out var mode) ? mode : Mode;

    public bool IsAllowed(string ruleId, Guid serverId, string match) => _allowed.Contains((ruleId, serverId, match));

    public static async Task<Policy> LoadAsync(PromptSecurityDbContext db, DateTimeOffset now, CancellationToken ct) {
        var settings = await db.Settings.AsNoTracking().FirstOrDefaultAsync(ct).ConfigureAwait(false) ?? new SettingsRecord();
        var ruleSettings = await db.RuleSettings.AsNoTracking().ToDictionaryAsync(r => r.RuleId, ct).ConfigureAwait(false);
        var serverModes = await db.ServerModes.AsNoTracking().ToDictionaryAsync(s => s.ServerId, s => s.Mode, ct).ConfigureAwait(false);
        var allowed = await db.Allowances.AsNoTracking().Where(a => a.ExpiresAt > now)
            .Select(a => new { a.RuleId, a.ServerId, a.Match }).ToListAsync(ct).ConfigureAwait(false);
        var rules = RuleCatalog.All
            .Select(d => ruleSettings.TryGetValue(d.Id, out var s) ? (d, s.Enabled, s.Severity, s.Action) : (d, true, d.Severity, d.Action))
            .Where(r => r.Item2)
            .Select(r => new ActiveRule(r.d, r.Item3, r.Item4))
            .ToList();
        var custom = await db.CustomRules.AsNoTracking().Where(r => r.Enabled).ToListAsync(ct).ConfigureAwait(false);
        rules.AddRange(custom.Select(CustomRules.ToDefinition).OfType<RuleDefinition>().Select(d => new ActiveRule(d, d.Severity, d.Action)));
        return new Policy(settings.Mode, settings.FailMode, rules, serverModes,
            [.. allowed.Select(a => (a.RuleId, a.ServerId, a.Match))], now);
    }
}

/// <summary>Holds the current policy for this node. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class PolicyCache : IDisposable {
    private readonly PromptSecurityStore _store;
    private readonly TimeProvider _time;
    private readonly TimeSpan _refresh;
    private readonly SemaphoreSlim _loading = new(1, 1);
    private Policy? _current;
    private bool _stale = true;

    internal PolicyCache(PromptSecurityStore store, TimeProvider time, IOptions<PromptSecurityOptions> options) {
        _store = store;
        _time = time;
        _refresh = options.Value.PolicyRefreshInterval;
    }

    internal void Invalidate() => _stale = true;

    internal async ValueTask<Policy> CurrentAsync(CancellationToken ct) {
        var current = _current;
        if (current is not null && !_stale && _time.GetUtcNow() - current.LoadedAt < _refresh) {
            return current;
        }
        await _loading.WaitAsync(ct).ConfigureAwait(false);
        try {
            current = _current;
            if (current is not null && !_stale && _time.GetUtcNow() - current.LoadedAt < _refresh) {
                return current;
            }
            _stale = false;
            var db = await _store.OpenAsync(ct).ConfigureAwait(false);
            await using (db.ConfigureAwait(false)) {
                _current = await Policy.LoadAsync(db, _time.GetUtcNow(), ct).ConfigureAwait(false);
            }
            return _current;
        } catch {
            _stale = true;
            throw;
        } finally {
            _loading.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose() => _loading.Dispose();
}
