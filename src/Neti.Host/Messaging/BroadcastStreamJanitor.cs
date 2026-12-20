using StackExchange.Redis;

namespace Neti.Host.Messaging;

/// <summary>
/// Wolverine neither trims Redis streams nor removes consumer groups, and every node start adds a group
/// to the broadcast stream. This trims old entries and drops groups whose consumers have all gone quiet.
/// </summary>
internal sealed partial class BroadcastStreamJanitor(
    IConnectionMultiplexer redis,
    TimeProvider time,
    ILogger<BroadcastStreamJanitor> logger) : BackgroundService {
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan Retention = TimeSpan.FromHours(1);
    // Redis 7.2+ counts a blocking XREADGROUP as activity, so a live but quiet node never reaches this.
    private static readonly TimeSpan StaleGroupAfter = TimeSpan.FromHours(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        using var timer = new PeriodicTimer(Interval, time);
        do {
            try {
                await SweepAsync().ConfigureAwait(false);
            } catch (Exception ex) when (ex is RedisException or TimeoutException) {
                LogSweepFailed(logger, ex);
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    private async Task SweepAsync() {
        var db = redis.GetDatabase();
        if (!await db.KeyExistsAsync(Messaging.BroadcastStream).ConfigureAwait(false)) {
            return;
        }

        var minId = $"{(time.GetUtcNow() - Retention).ToUnixTimeMilliseconds()}-0";
        await db.ExecuteAsync("XTRIM", Messaging.BroadcastStream, "MINID", "~", minId).ConfigureAwait(false);

        foreach (var group in await db.StreamGroupInfoAsync(Messaging.BroadcastStream).ConfigureAwait(false)) {
            var name = group.Name;
            if (!name.StartsWith(Messaging.BroadcastGroupPrefix, StringComparison.Ordinal)
                || name == Messaging.BroadcastGroup) {
                continue;
            }
            var consumers = await db.StreamConsumerInfoAsync(Messaging.BroadcastStream, name).ConfigureAwait(false);
            if (consumers.All(c => c.IdleTimeInMilliseconds > StaleGroupAfter.TotalMilliseconds)) {
                await db.StreamDeleteConsumerGroupAsync(Messaging.BroadcastStream, name).ConfigureAwait(false);
                LogGroupRemoved(logger, name);
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Broadcast stream sweep failed")]
    private static partial void LogSweepFailed(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Information, Message = "Removed stale broadcast consumer group {Group}")]
    private static partial void LogGroupRemoved(ILogger logger, string group);
}
