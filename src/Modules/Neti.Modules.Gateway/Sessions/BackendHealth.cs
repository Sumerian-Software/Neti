using System.Collections.Concurrent;
using Neti.Modules.Gateway.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>Each server's recent answers on this node, from real traffic and reconnects. Per-user sessions count together.</summary>
internal sealed class BackendHealth(TimeProvider time) : IServerHealth {
    private readonly ConcurrentDictionary<string, Entry> _servers = new(StringComparer.Ordinal);

    public Func<string, int> OpenSessions { get; set; } = _ => 0;

    public void Succeeded(string server) {
        var entry = _servers.GetOrAdd(server, _ => new Entry());
        lock (entry) {
            entry.LastSuccessAt = time.GetUtcNow();
            entry.ConsecutiveFailures = 0;
        }
    }

    public void Failed(string server, Exception error) {
        var entry = _servers.GetOrAdd(server, _ => new Entry());
        lock (entry) {
            entry.LastFailureAt = time.GetUtcNow();
            entry.LastError = Describe(error);
            entry.ConsecutiveFailures++;
        }
    }

    public IReadOnlyDictionary<string, ServerHealth> Snapshot() => _servers.ToDictionary(p => p.Key, p => {
        lock (p.Value) {
            var e = p.Value;
            var state = e.ConsecutiveFailures > 0 ? ServerHealthState.Failing
                : e.LastSuccessAt is not null ? ServerHealthState.Healthy : ServerHealthState.Unknown;
            return new ServerHealth(p.Key, state, e.LastSuccessAt, e.LastFailureAt, e.LastError, e.ConsecutiveFailures, OpenSessions(p.Key), Environment.MachineName);
        }
    }, StringComparer.Ordinal);

    private static string Describe(Exception error) {
        var root = error;
        while (root.InnerException is { } inner && root is not HttpRequestException) {
            root = inner;
        }
        var text = $"{root.GetType().Name}: {root.Message}";
        return text.Length > 300 ? text[..300] : text;
    }

    private sealed class Entry {
        public DateTimeOffset? LastSuccessAt { get; set; }

        public DateTimeOffset? LastFailureAt { get; set; }

        public string? LastError { get; set; }

        public int ConsecutiveFailures { get; set; }
    }
}
