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
    private volatile Loaded? _loaded;
    private volatile bool _stale = true;

    internal ApprovalPolicy(IDbContextFactory<ApprovalsDbContext> databases, TimeProvider time) {
        _databases = databases;
        _time = time;
    }

    /// <inheritdoc />
    public void Dispose() => _reload.Dispose();

    internal void Invalidate() => _stale = true;

    internal async ValueTask<(SettingsRecord Settings, FrozenDictionary<(Guid, string), ToolApprovalRule> Rules)> CurrentAsync(CancellationToken ct) {
        var loaded = _loaded;
        if (loaded is not null && !_stale && _time.GetUtcNow() - loaded.At < MaxAge) {
            return (loaded.Settings, loaded.Rules);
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
                        loaded = new Loaded(_time.GetUtcNow(), settings, rules.ToFrozenDictionary(r => (r.ServerId, r.Tool), r => r.Rule));
                    }
                } catch (Exception) when (_loaded is not null && !ct.IsCancellationRequested) {
                    loaded = _loaded;
                }
                _loaded = loaded;
            }
            return (loaded!.Settings, loaded.Rules);
        } finally {
            _reload.Release();
        }
    }

    private sealed record Loaded(DateTimeOffset At, SettingsRecord Settings, FrozenDictionary<(Guid, string), ToolApprovalRule> Rules);
}

/// <summary>Reloads this node's approval policy after a change on any node.</summary>
public static class ApprovalSettingsChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(ApprovalSettingsChanged message, ApprovalPolicy policy) {
        ArgumentNullException.ThrowIfNull(policy);
        policy.Invalidate();
    }
}
