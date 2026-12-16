using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

/// <summary>
/// The access rules, held in memory and reloaded when they change on any node, or every minute. If a reload fails the
/// previous rules stay; with none loaded yet, the gateway's calls fail rather than open restricted servers. Public only
/// so Wolverine's generated handlers can take it.
/// </summary>
public sealed partial class AccessPolicy : IAccessPolicy, IDisposable {
    private static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(1);
    private readonly IDbContextFactory<AccessDbContext> _databases;
    private readonly TimeProvider _time;
    private readonly ILogger<AccessPolicy> _logger;
    private readonly SemaphoreSlim _reload = new(1, 1);
    private volatile Snapshot? _snapshot;
    private volatile bool _stale = true;

    internal AccessPolicy(IDbContextFactory<AccessDbContext> databases, TimeProvider time, ILogger<AccessPolicy> logger) {
        _databases = databases;
        _time = time;
        _logger = logger;
    }

    internal void Invalidate() => _stale = true;

    /// <inheritdoc />
    public void Dispose() => _reload.Dispose();

    public async ValueTask<bool> CanUseServerAsync(string? subject, Guid serverId, CancellationToken cancellationToken) {
        var snapshot = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        if (!snapshot.ServerGroups.TryGetValue(serverId, out var groups)) {
            return true;
        }
        return subject is not null && snapshot.GroupsOf(subject).Overlaps(groups);
    }

    public async ValueTask<bool> IsOfferedAsync(Guid serverId, string tool, CancellationToken cancellationToken) {
        var snapshot = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        if (snapshot.Overrides.TryGetValue((serverId, tool), out var change) && change.Retired) {
            return false;
        }
        return snapshot.Choices.TryGetValue((serverId, tool), out var enabled) ? enabled : !snapshot.Allowlist.Contains(serverId);
    }

    public async ValueTask<ToolOverride> OverrideAsync(Guid serverId, string tool, CancellationToken cancellationToken) {
        var snapshot = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        return snapshot.Overrides.GetValueOrDefault((serverId, tool)) ?? ToolOverride.None;
    }

    public async ValueTask RecordToolsAsync(Guid serverId, IReadOnlyList<(string Name, string? Description)> tools, CancellationToken cancellationToken) {
        var snapshot = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        var changed = tools.Where(t => !snapshot.Known.TryGetValue((serverId, t.Name), out var known) || known != Trim(t.Description))
            .DistinctBy(t => t.Name).ToList();
        if (changed.Count == 0) {
            return;
        }
        try {
            await WriteToolsAsync(snapshot, serverId, changed, cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            LogRecordToolsFailed(_logger, ex, serverId);
        }
    }

    private async Task WriteToolsAsync(Snapshot snapshot, Guid serverId, List<(string Name, string? Description)> changed, CancellationToken cancellationToken) {
        var db = await _databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = _time.GetUtcNow();
            foreach (var (name, description) in changed.Where(t => t.Name.Length <= 128)) {
                var text = Trim(description);
                await db.Database.ExecuteSqlAsync($"""
                    INSERT INTO access.tools (server_id, name, description, enabled, first_seen_at)
                    VALUES ({serverId}, {name}, {text}, NULL, {now})
                    ON CONFLICT (server_id, name) DO UPDATE SET description = EXCLUDED.description
                    """, cancellationToken).ConfigureAwait(false);
                snapshot.Known[(serverId, name)] = text;
            }
        }
    }

    internal async ValueTask<IReadOnlySet<Guid>> GroupsOfAsync(string subject, CancellationToken cancellationToken) =>
        (await CurrentAsync(cancellationToken).ConfigureAwait(false)).GroupsOf(subject);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not record the tools of server {ServerId}; retrying on the next listing")]
    private static partial void LogRecordToolsFailed(ILogger logger, Exception ex, Guid serverId);

    private static string? Trim(string? description) => description is { Length: > 4000 } ? description[..4000] : description;

    private async ValueTask<Snapshot> CurrentAsync(CancellationToken cancellationToken) {
        var snapshot = _snapshot;
        if (snapshot is not null && !_stale && _time.GetUtcNow() - snapshot.LoadedAt < MaxAge) {
            return snapshot;
        }
        await _reload.WaitAsync(cancellationToken).ConfigureAwait(false);
        try {
            snapshot = _snapshot;
            if (snapshot is not null && !_stale && _time.GetUtcNow() - snapshot.LoadedAt < MaxAge) {
                return snapshot;
            }
            _stale = false;
            try {
                snapshot = await LoadAsync(cancellationToken).ConfigureAwait(false);
            } catch (Exception) when (_snapshot is not null && !cancellationToken.IsCancellationRequested) {
                return _snapshot;
            }
            _snapshot = snapshot;
            return snapshot;
        } finally {
            _reload.Release();
        }
    }

    private async Task<Snapshot> LoadAsync(CancellationToken ct) {
        var db = await _databases.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var servers = await db.Servers.AsNoTracking().ToListAsync(ct).ConfigureAwait(false);
            var groups = await db.Groups.AsNoTracking().ToListAsync(ct).ConfigureAwait(false);
            var people = await db.People.AsNoTracking().Select(p => new { p.Subject, p.Claims }).ToListAsync(ct).ConfigureAwait(false);
            var tools = await db.Tools.AsNoTracking().ToListAsync(ct).ConfigureAwait(false);
            return new Snapshot(
                _time.GetUtcNow(),
                servers.Where(s => s.GroupIds.Count > 0).ToFrozenDictionary(s => s.ServerId, s => (IReadOnlySet<Guid>)s.GroupIds.ToFrozenSet()),
                servers.Where(s => s.ToolMode == ToolModes.Allowlist).Select(s => s.ServerId).ToFrozenSet(),
                tools.Where(t => t.Enabled is not null).ToFrozenDictionary(t => (t.ServerId, t.Name), t => t.Enabled!.Value),
                tools.Select(t => (Key: (t.ServerId, t.Name), Override: ToolOverrides.From(t))).Where(t => t.Override.IsSet)
                    .ToFrozenDictionary(t => t.Key, t => t.Override),
                new ConcurrentDictionary<(Guid, string), string?>(tools.Select(t => KeyValuePair.Create((t.ServerId, t.Name), t.Description))),
                groups.Select(g => new GroupRule(g.Id, g.Subjects.ToFrozenSet(StringComparer.Ordinal), AccessJson.Matches(g.Claims))).ToList(),
                people.ToFrozenDictionary(p => p.Subject, p => AccessJson.Claims(p.Claims), StringComparer.Ordinal));
        }
    }

    private sealed record GroupRule(Guid Id, FrozenSet<string> Subjects, IReadOnlyList<ClaimMatch> Claims);

    private sealed record Snapshot(
        DateTimeOffset LoadedAt,
        FrozenDictionary<Guid, IReadOnlySet<Guid>> ServerGroups,
        FrozenSet<Guid> Allowlist,
        FrozenDictionary<(Guid, string), bool> Choices,
        FrozenDictionary<(Guid, string), ToolOverride> Overrides,
        ConcurrentDictionary<(Guid, string), string?> Known,
        IReadOnlyList<GroupRule> Groups,
        FrozenDictionary<string, IReadOnlyList<PersonClaim>> PeopleClaims) {
        private readonly ConcurrentDictionary<string, IReadOnlySet<Guid>> _memberships = new(StringComparer.Ordinal);

        public IReadOnlySet<Guid> GroupsOf(string subject) => _memberships.GetOrAdd(subject, s => {
            var claims = PeopleClaims.GetValueOrDefault(s) ?? [];
            return Groups.Where(g => g.Subjects.Contains(s) || g.Claims.Any(m => claims.Any(c =>
                    string.Equals(c.Type, m.Claim, StringComparison.Ordinal) && string.Equals(c.Value, m.Value, StringComparison.Ordinal))))
                .Select(g => g.Id).ToFrozenSet();
        });
    }
}

internal static class ToolOverrides {
    public static ToolOverride From(ToolRecord t) =>
        new(t.TitleOverride, t.DescriptionOverride, t.ReadOnlyHint, t.DestructiveHint, t.RetiredAt is not null, t.RetiredHint);
}

internal static class AccessJson {
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public static string From(IEnumerable<PersonClaim> claims) => JsonSerializer.Serialize(claims.ToList(), Options);

    public static string From(IEnumerable<ClaimMatch> matches) => JsonSerializer.Serialize(matches.ToList(), Options);

    public static IReadOnlyList<PersonClaim> Claims(string json) => JsonSerializer.Deserialize<List<PersonClaim>>(json, Options) ?? [];

    public static IReadOnlyList<ClaimMatch> Matches(string json) => JsonSerializer.Deserialize<List<ClaimMatch>>(json, Options) ?? [];
}
