using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;
using Wolverine;
using Wolverine.EntityFrameworkCore;
using Wolverine.ErrorHandling;
using Wolverine.Runtime.Handlers;

namespace Neti.Modules.Approvals;

/// <summary>Tell one channel about a blocked text; each channel retries on its own.</summary>
public sealed record SendDetectionAlert(Guid ChannelId, DetectionAlert Alert);

/// <summary>Report what repeated during a window, or forget the text when nothing did.</summary>
public sealed record CloseAlertWindow(string RepeatKey, Guid Window);

/// <summary>Alerts on the first block of a text, then only counts it until its window closes.</summary>
public static class DetectionsBlockedHandler {
    /// <summary>Retries when another node changed the same window.</summary>
    public static void Configure(HandlerChain chain) => AlertWindows.Configure(chain);

    /// <summary>Wolverine handler.</summary>
    public static async Task<OutgoingMessages> Handle(
        DetectionsBlocked message, ApprovalsDbContext db, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(store);
        var outgoing = new OutgoingMessages();
        var channels = await AlertWindows.ChannelsAsync(db, cancellationToken).ConfigureAwait(false);
        var groups = message.Items.Where(d => channels.Any(c => d.Severity >= c.MinSeverity)).GroupBy(d => d.RepeatKey).ToList();
        if (groups.Count == 0) {
            return outgoing;
        }
        var now = store.Time.GetUtcNow();
        var keys = groups.Select(g => g.Key).ToList();
        var windows = await db.AlertWindows.Where(w => keys.Contains(w.RepeatKey)).ToDictionaryAsync(w => w.RepeatKey, cancellationToken).ConfigureAwait(false);
        foreach (var group in groups) {
            var alert = DetectionAlert.From(group);
            if (!windows.TryGetValue(group.Key, out var window)) {
                window = new AlertWindowRecord { RepeatKey = group.Key };
                db.AlertWindows.Add(window);
            } else {
                alert = window.Earlier?.And(alert) ?? alert with { Repeat = true };
                if (window.EndsAt + AlertWindows.Overdue > now) {
                    window.Repeats = JsonSerializer.Serialize(alert);
                    continue;
                }
            }
            AlertWindows.Announce(outgoing, channels, alert);
            AlertWindows.Open(outgoing, window, now);
        }
        return outgoing;
    }
}

/// <summary>Reports a closed window's repeats and opens the next one.</summary>
public static class CloseAlertWindowHandler {
    /// <summary>Retries when another node changed the same window.</summary>
    public static void Configure(HandlerChain chain) => AlertWindows.Configure(chain);

    /// <summary>Wolverine handler.</summary>
    public static async Task<OutgoingMessages> Handle(CloseAlertWindow message, ApprovalsDbContext db, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(store);
        var outgoing = new OutgoingMessages();
        var window = await db.AlertWindows.FirstOrDefaultAsync(w => w.RepeatKey == message.RepeatKey && w.Window == message.Window, cancellationToken)
            .ConfigureAwait(false);
        if (window is null) {
            return outgoing;
        }
        if (window.Earlier is not { } repeats) {
            db.AlertWindows.Remove(window);
            return outgoing;
        }
        AlertWindows.Announce(outgoing, await AlertWindows.ChannelsAsync(db, cancellationToken).ConfigureAwait(false), repeats);
        AlertWindows.Open(outgoing, window, store.Time.GetUtcNow());
        return outgoing;
    }
}

/// <summary>Sends one detection alert through one channel.</summary>
public static class SendDetectionAlertHandler {
    /// <summary>Retries quickly, then on a schedule, then gives up to the dead-letter queue.</summary>
    public static void Configure(HandlerChain chain) => NotificationDelivery.Configure(chain);

    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(
        SendDetectionAlert message, ApprovalsStore store, NotificationSender sender, ApprovalLinks links, IDbContextOutbox outbox, Envelope envelope,
        CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(sender);
        ArgumentNullException.ThrowIfNull(envelope);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var channel = await db.Channels.AsNoTracking().FirstOrDefaultAsync(c => c.Id == message.ChannelId, cancellationToken).ConfigureAwait(false);
            if (channel is not { Enabled: true, Detections: true }) {
                return;
            }
            var alert = message.Alert;
            await NotificationDelivery.AttemptAsync(
                db, sender, outbox, envelope, channel, DetectionNotice.From(alert, links), "promptsecurity.notification.sent",
                $"detection {alert.DetectionId}{(alert.Repeat ? $", {alert.Count} more" : "")}", store.Time.GetUtcNow(), cancellationToken).ConfigureAwait(false);
        }
    }
}

internal static class AlertWindows {
    /// <summary>How late a window's closing message may be before the next block stops waiting for it.</summary>
    public static readonly TimeSpan Overdue = TimeSpan.FromMinutes(10);

    private static readonly TimeSpan Length = TimeSpan.FromHours(1);

    public static void Configure(HandlerChain chain) {
        ArgumentNullException.ThrowIfNull(chain);
        chain.OnException<DbUpdateException>()
            .RetryWithCooldown(TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(250), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5))
            .Then.ScheduleRetry(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(5))
            .Then.MoveToErrorQueue();
    }

    public static Task<List<ChannelRecord>> ChannelsAsync(ApprovalsDbContext db, CancellationToken cancellationToken) =>
        db.Channels.AsNoTracking().Where(c => c.Enabled && c.Detections).ToListAsync(cancellationToken);

    public static void Announce(OutgoingMessages outgoing, IEnumerable<ChannelRecord> channels, DetectionAlert alert) =>
        outgoing.AddRange(channels.Where(c => alert.Severity >= c.MinSeverity).Select(c => new SendDetectionAlert(c.Id, alert)));

    public static void Open(OutgoingMessages outgoing, AlertWindowRecord window, DateTimeOffset now) {
        window.Window = Guid.NewGuid();
        window.EndsAt = now + Length;
        window.Repeats = null;
        outgoing.Delay(new CloseAlertWindow(window.RepeatKey, window.Window), Length);
    }
}
