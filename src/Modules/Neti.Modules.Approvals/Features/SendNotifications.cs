using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Approvals.Contracts;
using Neti.Persistence;
using Wolverine;
using Wolverine.EntityFrameworkCore;
using Wolverine.ErrorHandling;
using Wolverine.Runtime.Handlers;

namespace Neti.Modules.Approvals;

/// <summary>Notify one channel about one approval request; each channel retries on its own.</summary>
public sealed record SendApprovalNotification(Guid ChannelId, Guid ApprovalId);

/// <summary>Fans a new approval request out to every enabled channel.</summary>
public static class ApprovalRequestedHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<OutgoingMessages> Handle(ApprovalRequested message, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(store);
        var now = store.Time.GetUtcNow();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var first = await db.Approvals.Where(a => a.Id == message.Id && a.NotifiedAt == null)
                .ExecuteUpdateAsync(u => u.SetProperty(a => a.NotifiedAt, now), cancellationToken).ConfigureAwait(false) == 1;
            if (!first) {
                return new OutgoingMessages();
            }
            var channels = await db.Channels.AsNoTracking().Where(c => c.Enabled && c.Approvals).Select(c => c.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
            var outgoing = new OutgoingMessages();
            outgoing.AddRange(channels.Select(id => new SendApprovalNotification(id, message.Id)));
            return outgoing;
        }
    }
}

/// <summary>Sends one approval notice through one channel, while the request is still waiting.</summary>
public static class SendApprovalNotificationHandler {
    /// <summary>Retries quickly, then on a schedule, then gives up to the dead-letter queue.</summary>
    public static void Configure(HandlerChain chain) => NotificationDelivery.Configure(chain);

    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(
        SendApprovalNotification message, ApprovalsStore store, NotificationSender sender, ApprovalLinks links, IDbContextOutbox outbox, Envelope envelope,
        CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(sender);
        ArgumentNullException.ThrowIfNull(envelope);
        var now = store.Time.GetUtcNow();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var channel = await db.Channels.AsNoTracking().FirstOrDefaultAsync(c => c.Id == message.ChannelId, cancellationToken).ConfigureAwait(false);
            var approval = await db.Approvals.AsNoTracking().FirstOrDefaultAsync(a => a.Id == message.ApprovalId, cancellationToken).ConfigureAwait(false);
            if (channel is not { Enabled: true } || approval is not { State: ApprovalState.Pending } || approval.ExpiresAt <= now) {
                return;
            }
            await NotificationDelivery.AttemptAsync(
                db, sender, outbox, envelope, channel, ApprovalNotice.From(approval, links), "approval.notification.sent", $"request {approval.Id}", now,
                cancellationToken).ConfigureAwait(false);
        }
    }
}

/// <summary>One audited attempt to deliver a notice, and how failed ones are retried.</summary>
internal static class NotificationDelivery {
    private static readonly TimeSpan[] Cooldowns = [TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(30)];

    public static void Configure(HandlerChain chain) {
        ArgumentNullException.ThrowIfNull(chain);
        chain.OnException<PermanentNotificationException>().MoveToErrorQueue();
        chain.OnException<Exception>()
            .RetryWithCooldown(Cooldowns)
            .Then.ScheduleRetry(TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(10), TimeSpan.FromMinutes(30))
            .Then.MoveToErrorQueue();
    }

    public static async Task AttemptAsync(
        ApprovalsDbContext db, NotificationSender sender, IDbContextOutbox outbox, Envelope envelope, ChannelRecord channel, INotice notice, string action,
        string subject, DateTimeOffset now, CancellationToken cancellationToken) {
        var about = subject + (envelope.Attempts > 1 ? $", attempt {envelope.Attempts}" : "");
        try {
            await sender.SendAsync(channel, notice, cancellationToken).ConfigureAwait(false);
        } catch (InvalidOperationException ex) {
            var error = ChannelRules.Truncate(ex.Message);
            await NotificationResults.RecordAsync(db, channel.Id, now, error, CancellationToken.None).ConfigureAwait(false);
            await ModuleOutbox.SaveAsync(outbox, db, CancellationToken.None, Sent(action, channel, AuditOutcome.Failure, $"{about}: {error}")).ConfigureAwait(false);
            // The quick retries' cooldowns can be shorter than the receiver asked for; the scheduled ones are longer than the cap.
            var wait = (ex as ThrottledNotificationException)?.RetryAfter ?? TimeSpan.Zero;
            if (envelope.Attempts is > 0 and var attempt && attempt <= Cooldowns.Length && wait > Cooldowns[attempt - 1]) {
                await Task.Delay(wait - Cooldowns[attempt - 1], cancellationToken).ConfigureAwait(false);
            }
            throw;
        }
        await NotificationResults.RecordAsync(db, channel.Id, now, null, cancellationToken).ConfigureAwait(false);
        await ModuleOutbox.SaveAsync(outbox, db, CancellationToken.None, Sent(action, channel, AuditOutcome.Success, about)).ConfigureAwait(false);
    }

    private static AuditRecorded Sent(string action, ChannelRecord channel, AuditOutcome outcome, string reason) => new(new AuditEvent {
        Action = action,
        Outcome = outcome,
        Target = channel.Name,
        Reason = reason,
    });
}

internal static class NotificationResults {
    public static Task RecordAsync(ApprovalsDbContext db, Guid channelId, DateTimeOffset now, string? error, CancellationToken cancellationToken) =>
        db.Channels.Where(c => c.Id == channelId).ExecuteUpdateAsync(u => {
            if (error is null) {
                u.SetProperty(c => c.LastSentAt, now).SetProperty(c => c.LastError, (string?)null);
            } else {
                u.SetProperty(c => c.LastError, error);
            }
        }, cancellationToken);
}
