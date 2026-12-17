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
            if (setup is not { CodeHash: not null } || setup.ExpiresAt < time.GetUtcNow() || setup.FailedAttempts >= SetupCodes.MaxAttempts) {
                return (SetupCodeCheck.Unavailable, 0);
            }
            if (SetupCodes.Matches(code, setup.CodeHash)) {
                return (SetupCodeCheck.Valid, SetupCodes.MaxAttempts - setup.FailedAttempts);
            }
            var failed = await db.Database.SqlQuery<int>(
                $"UPDATE access.setup SET failed_attempts = failed_attempts + 1 WHERE id = 1 RETURNING failed_attempts AS \"Value\"")
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            var left = SetupCodes.MaxAttempts - failed.FirstOrDefault();
            return left > 0 ? (SetupCodeCheck.Wrong, left) : (SetupCodeCheck.Unavailable, 0);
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
