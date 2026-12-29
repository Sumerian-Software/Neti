using System.Collections.Concurrent;
using System.Collections.Frozen;
using Neti.Modules.Access.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Gateway;

/// <summary>
/// The gateway's own copy of the access rules, fetched from the Access module after a change on any node, or every
/// minute. If a refresh fails the previous rules stay; with none fetched yet, calls fail rather than open restricted servers.
/// </summary>
public sealed class AccessRules(IWolverineRuntime runtime, TimeProvider time) : IDisposable {
    private static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(1);
    private readonly SemaphoreSlim _refresh = new(1, 1);
    private readonly ConcurrentDictionary<(Guid, string), SeenTool> _reported = new();
    private volatile Rules? _rules;
    private volatile bool _stale = true;

    /// <inheritdoc />
    public void Dispose() => _refresh.Dispose();

    internal void Invalidate() => _stale = true;

    /// <summary>Whether the person may use the server; one nobody has been given access to yet is open to nobody.</summary>
    public async ValueTask<bool> CanUseServerAsync(string? subject, Guid serverId, CancellationToken cancellationToken) {
        var rules = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        if (!rules.Servers.TryGetValue(serverId, out var server)) {
            return false;
        }
        return server.Audience switch {
            ServerAudience.Everyone => true,
            ServerAudience.Groups => subject is not null && rules.MemberGroups.TryGetValue(subject, out var held) && held.Overlaps(server.Groups),
            _ => false,
        };
    }

    /// <summary>The access groups the person is in now.</summary>
    public async ValueTask<IReadOnlyList<Guid>> GroupsAsync(string? subject, CancellationToken cancellationToken) {
        var rules = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        return subject is not null && rules.MemberGroups.TryGetValue(subject, out var held) ? [.. held] : [];
    }

    /// <summary>Whether the tool is offered: retired tools never are; otherwise the admin's choice, or the server's default.</summary>
    public async ValueTask<bool> IsOfferedAsync(Guid serverId, string tool, CancellationToken cancellationToken) {
        var rules = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        if (rules.Tools.TryGetValue((serverId, tool), out var rule)) {
            if (rule.Override?.Retired == true) {
                return false;
            }
            if (rule.Choice is { } choice) {
                return choice;
            }
        }
        return !rules.Allowlist.Contains(serverId);
    }

    /// <summary>The admin's changes to how the tool is presented.</summary>
    public async ValueTask<ToolOverride> OverrideAsync(Guid serverId, string tool, CancellationToken cancellationToken) {
        var rules = await CurrentAsync(cancellationToken).ConfigureAwait(false);
        return rules.Tools.TryGetValue((serverId, tool), out var rule) ? rule.Override ?? ToolOverride.None : ToolOverride.None;
    }

    /// <summary>Tells the Access module about tools it hasn't heard of from this node, or whose description, title or hints changed.</summary>
    public async ValueTask RecordToolsAsync(Guid serverId, IReadOnlyList<SeenTool> tools, CancellationToken cancellationToken) {
        var changed = tools.DistinctBy(t => t.Name)
            .Where(t => !_reported.TryGetValue((serverId, t.Name), out var known) || known != t).ToList();
        if (changed.Count == 0) {
            return;
        }
        await new Wolverine.Runtime.MessageBus(runtime).PublishAsync(new ServerToolsSeen(serverId, changed)).ConfigureAwait(false);
        foreach (var tool in changed) {
            _reported[(serverId, tool.Name)] = tool;
        }
    }

    private async ValueTask<Rules> CurrentAsync(CancellationToken cancellationToken) {
        var rules = _rules;
        if (rules is not null && !_stale && time.GetUtcNow() - rules.FetchedAt < MaxAge) {
            return rules;
        }
        await _refresh.WaitAsync(cancellationToken).ConfigureAwait(false);
        try {
            rules = _rules;
            if (rules is not null && !_stale && time.GetUtcNow() - rules.FetchedAt < MaxAge) {
                return rules;
            }
            _stale = false;
            try {
                var fetched = await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<GatewayAccessRules>(new GetGatewayAccessRules(), cancellationToken)
                    .ConfigureAwait(false);
                rules = Rules.From(fetched, time.GetUtcNow());
            } catch (Exception) when (_rules is not null && !cancellationToken.IsCancellationRequested) {
                return _rules;
            }
            _rules = rules;
            return rules;
        } finally {
            _refresh.Release();
        }
    }

    private sealed record Rules(
        DateTimeOffset FetchedAt,
        FrozenDictionary<Guid, (ServerAudience Audience, FrozenSet<Guid> Groups)> Servers,
        FrozenDictionary<string, FrozenSet<Guid>> MemberGroups,
        FrozenSet<Guid> Allowlist,
        FrozenDictionary<(Guid, string), ToolRule> Tools) {
        public static Rules From(GatewayAccessRules r, DateTimeOffset now) => new(
            now,
            r.Servers.ToFrozenDictionary(s => s.ServerId, s => (s.Audience, s.GroupIds.ToFrozenSet())),
            r.Members.ToFrozenDictionary(m => m.Subject, m => m.GroupIds.ToFrozenSet(), StringComparer.Ordinal),
            r.AllowlistServers.ToFrozenSet(),
            r.Tools.ToFrozenDictionary(t => (t.ServerId, t.Tool), t => t));
    }
}

/// <summary>
/// Once this node's Access module has dropped stale rules: marks the gateway's copy stale, then tells this node's clients
/// their tools changed, so the lists they fetch next use the new rules.
/// </summary>
public static class GatewayAccessRulesRefreshedHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(AccessRulesRefreshed message, AccessRules rules, ClientSessions clients) {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(clients);
        rules.Invalidate();
        await clients.ToolsChangedAsync(null).ConfigureAwait(false);
    }
}
