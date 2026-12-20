using System.Diagnostics;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>This node's scan counts and timings. Counts are flushed to the database by <see cref="DetectionWriter"/>.</summary>
internal sealed class ScanStats(TimeProvider time) {
    private const int Samples = 1024;
    private readonly double[] _durations = new double[Samples];
    private readonly Lock _gate = new();
    private readonly Queue<DateTimeOffset> _failures = new();
    private static readonly DateTimeOffset NodeStartedAt = Started();
    private long _unflushed;
    private int _next;
    private int _filled;

    public void Scanned(long startedTimestamp) {
        Interlocked.Increment(ref _unflushed);
        var ms = Stopwatch.GetElapsedTime(startedTimestamp).TotalMilliseconds;
        lock (_gate) {
            _durations[_next] = ms;
            _next = (_next + 1) % Samples;
            _filled = Math.Min(_filled + 1, Samples);
        }
    }

    private static DateTimeOffset Started() {
        using var process = Process.GetCurrentProcess();
        return new DateTimeOffset(process.StartTime.ToUniversalTime(), TimeSpan.Zero);
    }

    public void Failed() {
        lock (_gate) {
            _failures.Enqueue(time.GetUtcNow());
        }
    }

    public long TakeUnflushed() => Interlocked.Exchange(ref _unflushed, 0);

    public void Return(long count) => Interlocked.Add(ref _unflushed, count);

    public ScannerHealth Health {
        get {
            lock (_gate) {
                var cutoff = time.GetUtcNow().AddHours(-1);
                while (_failures.Count > 0 && _failures.Peek() < cutoff) {
                    _failures.Dequeue();
                }
                var p95 = 0d;
                if (_filled > 0) {
                    var sorted = _durations.Take(_filled).Order().ToArray();
                    p95 = sorted[(int)Math.Ceiling(sorted.Length * 0.95) - 1];
                }
                return new ScannerHealth(_failures.Count == 0, _failures.Count, Math.Round(p95, 2), NodeStartedAt);
            }
        }
    }
}
