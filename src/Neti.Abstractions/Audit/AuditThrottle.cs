using System.Collections.Concurrent;

namespace Neti.Abstractions.Audit;

/// <summary>Lets one audit event a minute through for each key, so repeated refusals can't fill the audit trail.</summary>
public sealed class AuditThrottle(TimeProvider time) {
    private static readonly TimeSpan Every = TimeSpan.FromMinutes(1);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recorded = new(StringComparer.Ordinal);
    private DateTimeOffset _sweptAt = time.GetUtcNow();

    /// <summary>True when nothing was recorded for this key in the last minute.</summary>
    public bool ShouldRecord(string key) {
        var now = time.GetUtcNow();
        if (now - _sweptAt >= Every) {
            _sweptAt = now;
            foreach (var stale in _recorded.Where(p => now - p.Value >= Every)) {
                _recorded.TryRemove(stale);
            }
        }
        return _recorded.TryAdd(key, now)
            || (_recorded.TryGetValue(key, out var last) && now - last >= Every && _recorded.TryUpdate(key, now, last));
    }
}
