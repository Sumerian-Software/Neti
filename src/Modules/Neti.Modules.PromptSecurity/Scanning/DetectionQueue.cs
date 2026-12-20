using System.Collections.Concurrent;
using System.Threading.Channels;
using Microsoft.Extensions.Options;

namespace Neti.Modules.PromptSecurity;

/// <summary>Detections waiting to be written, so a scan never waits on the database.</summary>
internal sealed class DetectionQueue {
    private static readonly TimeSpan RepeatWindow = TimeSpan.FromHours(24);
    private readonly Channel<DetectionRecord> _channel;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recent = new(StringComparer.Ordinal);

    public DetectionQueue(IOptions<PromptSecurityOptions> options) =>
        _channel = Channel.CreateBounded<DetectionRecord>(new BoundedChannelOptions(options.Value.QueueCapacity) {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
        });

    public ChannelReader<DetectionRecord> Reader => _channel.Reader;

    public ValueTask WriteAsync(DetectionRecord detection, CancellationToken ct) =>
        _channel.Writer.TryWrite(detection) ? ValueTask.CompletedTask : _channel.Writer.WriteAsync(detection, ct);

    /// <summary>
    /// Whether a detection with this key was already queued in the last day. Tool descriptions are scanned on every
    /// listing, so the same finding is recorded once a day rather than on every list.
    /// </summary>
    public bool SeenRecently(string key, DateTimeOffset now) {
        if (_recent.TryGetValue(key, out var last) && now - last < RepeatWindow) {
            return true;
        }
        _recent[key] = now;
        if (_recent.Count > 10_000) {
            foreach (var old in _recent.Where(e => now - e.Value >= RepeatWindow).Select(e => e.Key)) {
                _recent.TryRemove(old, out _);
            }
        }
        return false;
    }

    public void Complete() => _channel.Writer.TryComplete();
}
