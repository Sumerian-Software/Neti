using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Neti.Modules.Auth;

/// <summary>Deletes expired tokens, revoked-family markers, codes, consents, sign-out markers and registered clients from the Auth schema.</summary>
internal sealed partial class ExpiredSignInCleanup(IDbContextFactory<AuthDbContext> databases, TimeProvider time, ILogger<ExpiredSignInCleanup> logger)
    : BackgroundService {
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(15);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        using var timer = new PeriodicTimer(Interval, time);
        do {
            try {
                await CleanAsync(stoppingToken).ConfigureAwait(false);
            } catch (DbException ex) {
                LogFailed(logger, ex);
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    private async Task CleanAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = time.GetUtcNow().ToUniversalTime();
            var removed = await db.AccessTokens.Where(a => a.ExpiresAt <= now).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false)
                + await db.RefreshTokens.Where(r => r.SpentUntil == null ? r.ExpiresAt <= now : r.SpentUntil <= now)
                    .ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false)
                + await db.RevokedFamilies.Where(f => f.ExpiresAt <= now).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false)
                + await db.AuthorizationCodes.Where(c => c.ExpiresAt <= now).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false)
                + await db.Consents.Where(c => c.ExpiresAt <= now).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false)
                + await db.SignedOut.Where(s => s.ExpiresAt <= now).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false)
                + await db.RegisteredClients.Where(c => c.ExpiresAt <= now).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            if (removed > 0) {
                LogRemoved(logger, removed);
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "Removed {Count} expired sign-in rows")]
    private static partial void LogRemoved(ILogger logger, int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Couldn't remove expired sign-in rows; retrying later")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
