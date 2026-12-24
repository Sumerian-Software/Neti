using System.Collections.Concurrent;

namespace Neti.Modules.Gateway;

/// <summary>Lets one connect prompt through for each person, server and client until they connect or a minute passes, so calls sent together don't each ask.</summary>
internal sealed class ConnectPrompts(TimeProvider time) {
    private static readonly TimeSpan Every = TimeSpan.FromMinutes(1);
    private readonly ConcurrentDictionary<(string Subject, Guid ServerId, string? ClientId), DateTimeOffset> _shown = new();

    public bool TryShow(string subject, Guid serverId, string? clientId) {
        var now = time.GetUtcNow();
        foreach (var stale in _shown.Where(p => now - p.Value >= Every)) {
            _shown.TryRemove(stale);
        }
        return _shown.TryAdd((subject, serverId, clientId), now);
    }

    public void Forget(string subject, Guid serverId) {
        foreach (var key in _shown.Keys.Where(k => k.Subject == subject && k.ServerId == serverId)) {
            _shown.TryRemove(key, out _);
        }
    }
}
