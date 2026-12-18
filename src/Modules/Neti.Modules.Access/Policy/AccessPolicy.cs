using Neti.Persistence;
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
public sealed partial class AccessPolicy : IAccessPolicy, IPermissions, IDisposable {
    private static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(1);
    private readonly IDbContextFactory<AccessDbContext> _databases;
    private readonly TimeProvider _time;
    private readonly ILogger<AccessPolicy> _logger;
    private readonly OwnerOptions _owners;
    private readonly SemaphoreSlim _reload = new(1, 1);
    private volatile Snapshot? _snapshot;
    private volatile bool _stale = true;

    internal AccessPolicy(IDbContextFactory<AccessDbContext> databases, TimeProvider time, ILogger<AccessPolicy> logger, OwnerOptions owners) {
        _owners = owners;
        _databases = databases;
        _time = time;
        _logger = logger;
    }

    internal void Invalidate() => _stale = true;

    /// <inheritdoc />
    public void Dispose() => _reload.Dispose();

    public async ValueTask<bool> CanUseServerAsync(string? subject, Guid serverId, CancellationToken cancellationToken) {
        var snapshot = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        if (!snapshot.ServerGroups.TryGetValue(serverId, out var access)) {
            return false;
        }
        return access.Audience switch {
            ServerAudience.Everyone => true,
            ServerAudience.Groups => subject is not null && snapshot.GroupsOf(subject).Overlaps(access.Groups),
            _ => false,
        };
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

    public async ValueTask RecordToolsAsync(Guid serverId, IReadOnlyList<SeenTool> tools, CancellationToken cancellationToken) {
        var snapshot = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        var changed = tools.Select(Trimmed).Where(t => !snapshot.Known.TryGetValue((serverId, t.Name), out var known) || known != t)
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

    private async Task WriteToolsAsync(Snapshot snapshot, Guid serverId, List<SeenTool> changed, CancellationToken cancellationToken) {
        var db = await _databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = _time.GetUtcNow();
            foreach (var tool in changed.Where(t => t.Name.Length <= 128)) {
                if (NetiStorage.IsMemory(db)) {
                    var record = await db.Tools.FirstOrDefaultAsync(t => t.ServerId == serverId && t.Name == tool.Name, cancellationToken).ConfigureAwait(false);
                    if (record is null) {
                        record = new ToolRecord { ServerId = serverId, Name = tool.Name, FirstSeenAt = now };
                        db.Tools.Add(record);
                    }
                    (record.Description, record.ServerTitle, record.ServerReadOnlyHint, record.ServerDestructiveHint) =
                        (tool.Description, tool.Title, tool.ReadOnlyHint, tool.DestructiveHint);
                    await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
                    snapshot.Known[(serverId, tool.Name)] = tool;
                    continue;
                }
                await db.Database.ExecuteSqlAsync($"""
                    INSERT INTO access.tools (server_id, name, description, server_title, server_read_only_hint, server_destructive_hint, enabled, first_seen_at)
                    VALUES ({serverId}, {tool.Name}, {tool.Description}, {tool.Title}, {tool.ReadOnlyHint}, {tool.DestructiveHint}, NULL, {now})
                    ON CONFLICT (server_id, name) DO UPDATE SET description = EXCLUDED.description, server_title = EXCLUDED.server_title,
                        server_read_only_hint = EXCLUDED.server_read_only_hint, server_destructive_hint = EXCLUDED.server_destructive_hint
                    """, cancellationToken).ConfigureAwait(false);
                snapshot.Known[(serverId, tool.Name)] = tool;
            }
        }
    }

    /// <summary>Whether configuration names any owner; when it does, nobody can claim ownership by signing in first.</summary>
    internal bool HasConfiguredOwners =>
        _owners.Subjects.Any(s => !string.IsNullOrWhiteSpace(s)) || _owners.Claims.Any(c => !string.IsNullOrWhiteSpace(c.Claim) && c.Values.Count > 0);

    public OwnerRules Owners => new([.. _owners.Subjects, .. _snapshot?.ClaimedOwners ?? []],
        [.. _owners.Claims.SelectMany(rule => rule.Values.Select(value => new ClaimMatch(rule.Claim, value)))]);

    public async ValueTask<PersonPermissions> ForAsync(string subject, CancellationToken cancellationToken) =>
        (await CurrentAsync(cancellationToken).ConfigureAwait(false)).PermissionsOf(subject, _owners);

    public async ValueTask<IReadOnlyList<RoleInfo>> ListRolesAsync(CancellationToken cancellationToken) {
        var db = await _databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var roles = await db.Roles.AsNoTracking().OrderBy(r => r.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            return roles.Select(r => new RoleInfo(r.Id, r.Name, r.Description, r.Permissions, r.Subjects, AccessJson.Matches(r.Claims), r.UpdatedAt, r.UpdatedBy))
                .ToList();
        }
    }

    internal async ValueTask<OwnerRules> OwnerRulesAsync(CancellationToken cancellationToken) {
        await CurrentAsync(cancellationToken).ConfigureAwait(false);
        return Owners;
    }

    internal async ValueTask<GatewayAccessRules> GatewayRulesAsync(CancellationToken cancellationToken) {
        var snapshot = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        var tools = snapshot.Choices.Keys.Union(snapshot.Overrides.Keys)
            .Select(k => new ToolRule(k.Item1, k.Item2, snapshot.Choices.TryGetValue(k, out var on) ? on : null, snapshot.Overrides.GetValueOrDefault(k)))
            .ToList();
        return new GatewayAccessRules(
            [.. snapshot.ServerGroups.Select(s => new ServerGroupRule(s.Key, s.Value.Audience, [.. s.Value.Groups]))],
            [.. snapshot.PeopleClaims.Keys.Select(subject => new MemberGroups(subject, [.. snapshot.GroupsOf(subject)])).Where(m => m.GroupIds.Count > 0)],
            [.. snapshot.Allowlist],
            tools);
    }

    internal async ValueTask<IReadOnlySet<Guid>> GroupsOfAsync(string subject, CancellationToken cancellationToken) =>
        (await CurrentAsync(cancellationToken).ConfigureAwait(false)).GroupsOf(subject);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not record the tools of server {ServerId}; retrying on the next listing")]
    private static partial void LogRecordToolsFailed(ILogger logger, Exception ex, Guid serverId);

    private static SeenTool Trimmed(SeenTool tool) => tool with {
        Description = tool.Description is { Length: > 4000 } d ? d[..4000] : tool.Description,
        Title = tool.Title is { Length: > 200 } t ? t[..200] : tool.Title,
    };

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
            var roles = await db.Roles.AsNoTracking().ToListAsync(ct).ConfigureAwait(false);
            var claimed = await db.Owners.AsNoTracking().Select(o => o.Subject).ToListAsync(ct).ConfigureAwait(false);
            return new Snapshot(
                _time.GetUtcNow(),
                servers.ToFrozenDictionary(s => s.ServerId, s => (s.Audience, (IReadOnlySet<Guid>)s.GroupIds.ToFrozenSet())),
                servers.Where(s => s.ToolMode == ToolModes.Allowlist).Select(s => s.ServerId).ToFrozenSet(),
                tools.Where(t => t.Enabled is not null).ToFrozenDictionary(t => (t.ServerId, t.Name), t => t.Enabled!.Value),
                tools.Select(t => (Key: (t.ServerId, t.Name), Override: ToolOverrides.From(t))).Where(t => t.Override.IsSet)
                    .ToFrozenDictionary(t => t.Key, t => t.Override),
                new ConcurrentDictionary<(Guid, string), SeenTool>(tools.Select(t => KeyValuePair.Create((t.ServerId, t.Name),
                    new SeenTool(t.Name, t.Description, t.ServerTitle, t.ServerReadOnlyHint, t.ServerDestructiveHint)))),
                groups.Select(g => new GroupRule(g.Id, g.Subjects.ToFrozenSet(StringComparer.Ordinal), AccessJson.Matches(g.Claims))).ToList(),
                people.ToFrozenDictionary(p => p.Subject, p => AccessJson.Claims(p.Claims), StringComparer.Ordinal),
                roles.Select(r => new RoleRule(r.Name, r.Permissions.ToFrozenSet(StringComparer.Ordinal), r.Subjects.ToFrozenSet(StringComparer.Ordinal),
                    AccessJson.Matches(r.Claims))).ToList(),
                claimed.ToFrozenSet(StringComparer.Ordinal));
        }
    }

    private sealed record GroupRule(Guid Id, FrozenSet<string> Subjects, IReadOnlyList<ClaimMatch> Claims);

    private sealed record RoleRule(string Name, FrozenSet<string> Permissions, FrozenSet<string> Subjects, IReadOnlyList<ClaimMatch> Claims);

    private sealed record Snapshot(
        DateTimeOffset LoadedAt,
        FrozenDictionary<Guid, (ServerAudience Audience, IReadOnlySet<Guid> Groups)> ServerGroups,
        FrozenSet<Guid> Allowlist,
        FrozenDictionary<(Guid, string), bool> Choices,
        FrozenDictionary<(Guid, string), ToolOverride> Overrides,
        ConcurrentDictionary<(Guid, string), SeenTool> Known,
        IReadOnlyList<GroupRule> Groups,
        FrozenDictionary<string, IReadOnlyList<PersonClaim>> PeopleClaims,
        IReadOnlyList<RoleRule> Roles,
        FrozenSet<string> ClaimedOwners) {
        private readonly ConcurrentDictionary<string, IReadOnlySet<Guid>> _memberships = new(StringComparer.Ordinal);
        private readonly ConcurrentDictionary<string, PersonPermissions> _permissions = new(StringComparer.Ordinal);

        public PersonPermissions PermissionsOf(string subject, OwnerOptions owners) => _permissions.GetOrAdd(subject, s => {
            var claims = PeopleClaims.GetValueOrDefault(s) ?? [];
            var owner = ClaimedOwners.Contains(s) || owners.Subjects.Contains(s, StringComparer.Ordinal)
                || owners.Claims.Any(rule => claims.Any(c => string.Equals(c.Type, rule.Claim, StringComparison.Ordinal)
                    && rule.Values.Contains(c.Value, StringComparer.Ordinal)));
            var held = Roles.Where(r => r.Subjects.Contains(s) || r.Claims.Any(m => claims.Any(c =>
                string.Equals(c.Type, m.Claim, StringComparison.Ordinal) && string.Equals(c.Value, m.Value, StringComparison.Ordinal)))).ToList();
            return new PersonPermissions(owner, held.SelectMany(r => r.Permissions).ToFrozenSet(StringComparer.Ordinal), [.. held.Select(r => r.Name).Order()]);
        });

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
