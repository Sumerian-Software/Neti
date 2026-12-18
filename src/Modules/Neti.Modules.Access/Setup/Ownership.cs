using Neti.Persistence;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

internal sealed class Ownership(IDbContextFactory<AccessDbContext> databases, AccessPolicy policy, TimeProvider time) : IOwnership {
    public async ValueTask<bool> HasOwnerAsync(CancellationToken cancellationToken) {
        if (policy.HasConfiguredOwners) {
            return true;
        }
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            return await db.Owners.AnyAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask<(SetupCodeCheck Result, int AttemptsLeft)> CheckSetupCodeAsync(string code, CancellationToken cancellationToken) {
        if (await HasOwnerAsync(cancellationToken).ConfigureAwait(false)) {
            return (SetupCodeCheck.Owned, 0);
        }
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var setup = await db.Setup.FirstOrDefaultAsync(s => s.Id == 1, cancellationToken).ConfigureAwait(false);
            var now = time.GetUtcNow();
            if (setup is not { CodeHash: not null } || setup.ExpiresAt < now) {
                return (SetupCodeCheck.Unavailable, 0);
            }
            if (SetupCodes.IsLocked(setup, now)) {
                return (SetupCodeCheck.Locked, 0);
            }
            if (SetupCodes.Matches(code, setup.CodeHash)) {
                return (SetupCodeCheck.Valid, SetupCodes.MaxAttempts - setup.FailedAttempts);
            }
            var windowStart = now - SetupCodes.Lockout;
            if (NetiStorage.IsMemory(db)) {
                setup.FailedAttempts = setup.LastFailedAt is null || setup.LastFailedAt < windowStart ? 1 : setup.FailedAttempts + 1;
                setup.LastFailedAt = now;
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
                var remaining = SetupCodes.MaxAttempts - setup.FailedAttempts;
                return remaining > 0 ? (SetupCodeCheck.Wrong, remaining) : (SetupCodeCheck.Locked, 0);
            }
            var failed = await db.Database.SqlQuery<int>($"""
                UPDATE access.setup
                SET failed_attempts = CASE WHEN last_failed_at IS NULL OR last_failed_at < {windowStart} THEN 1 ELSE failed_attempts + 1 END,
                    last_failed_at = {now}
                WHERE id = 1 RETURNING failed_attempts AS "Value"
                """).ToListAsync(cancellationToken).ConfigureAwait(false);
            var left = SetupCodes.MaxAttempts - failed.FirstOrDefault();
            return left > 0 ? (SetupCodeCheck.Wrong, left) : (SetupCodeCheck.Locked, 0);
        }
    }

    public async ValueTask<IReadOnlyList<OwnerInfo>> ListOwnersAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var owners = await db.Owners.AsNoTracking().OrderBy(o => o.ClaimedAt).ToListAsync(cancellationToken).ConfigureAwait(false);
            return owners.Select(o => new OwnerInfo(o.Subject, o.Name, o.ClaimedAt)).ToList();
        }
    }

    public async ValueTask<SetupProgress> GetProgressAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var setup = await db.Setup.AsNoTracking().FirstOrDefaultAsync(s => s.Id == 1, cancellationToken).ConfigureAwait(false);
            var acknowledged = (setup?.Acknowledged ?? []).Select(a => Enum.TryParse<SetupStep>(a, out var step) ? step : (SetupStep?)null)
                .OfType<SetupStep>().ToHashSet();
            return new SetupProgress(acknowledged, setup?.DismissedAt is not null);
        }
    }
}
