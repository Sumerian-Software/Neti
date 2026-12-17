using Neti.Modules.Approvals.Contracts;
using Neti.Modules.Audit.Contracts;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.Admin.Components;

/// <summary>What changed somewhere in Neti, as far as open admin pages care.</summary>
public enum LiveTopic {
    /// <summary>Approval requests or the approval policy.</summary>
    Approvals,

    /// <summary>Prompt security detections or settings.</summary>
    Detections,

    /// <summary>New audit events, which also carry server health.</summary>
    Audit,

}

/// <summary>
/// Tells open admin pages on this node that something changed on any node, so they refresh over the circuit they
/// already hold. Public only so Wolverine's generated handlers can take it.
/// </summary>
public sealed class LiveUpdates {
    internal event Action<LiveTopic>? Changed;

    /// <summary>Notifies subscribers that a topic changed.</summary>
    public void Notify(LiveTopic topic) => Changed?.Invoke(topic);

    internal LiveSubscription Subscribe(IReadOnlyCollection<LiveTopic> topics, Func<Task> refresh, TimeSpan? delay = null) =>
        new(this, topics, refresh, delay ?? TimeSpan.FromMilliseconds(500));
}

/// <summary>Runs a page's refresh once after a burst of changes to its topics settles.</summary>
internal sealed class LiveSubscription : IDisposable {
    private readonly LiveUpdates _hub;
    private readonly IReadOnlyCollection<LiveTopic> _topics;
    private readonly Func<Task> _refresh;
    private readonly Timer _timer;
    private readonly TimeSpan _delay;
    private int _disposed;

    internal LiveSubscription(LiveUpdates hub, IReadOnlyCollection<LiveTopic> topics, Func<Task> refresh, TimeSpan delay) {
        (_hub, _topics, _refresh, _delay) = (hub, topics, refresh, delay);
        _timer = new Timer(_ => _ = RunAsync());
        _hub.Changed += OnChanged;
    }

    private void OnChanged(LiveTopic topic) {
        if (_topics.Contains(topic) && Volatile.Read(ref _disposed) == 0) {
            _timer.Change(_delay, Timeout.InfiniteTimeSpan);
        }
    }

    private async Task RunAsync() {
        if (Volatile.Read(ref _disposed) != 0) {
            return;
        }
        try {
            await _refresh().ConfigureAwait(false);
        } catch (ObjectDisposedException) {
        } catch (InvalidOperationException) {
        }
    }

    public void Dispose() {
        if (Interlocked.Exchange(ref _disposed, 1) == 0) {
            _hub.Changed -= OnChanged;
            _timer.Dispose();
        }
    }
}

/// <summary>Wolverine handlers that turn admin-only broadcasts into live updates for this node's open pages.</summary>
public static class AdminLiveApprovalChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(ApprovalChanged message, LiveUpdates live) => live.Notify(LiveTopic.Approvals);
}

/// <summary>Wolverine handler.</summary>
public static class AdminLiveDetectionsChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(DetectionsChanged message, LiveUpdates live) => live.Notify(LiveTopic.Detections);
}

/// <summary>Wolverine handler.</summary>
public static class AdminLiveAuditAppendedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(AuditAppended message, LiveUpdates live) => live.Notify(LiveTopic.Audit);
}

