using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Neti.Modules.Auth;

/// <summary>
/// Keeps sign-ins in the Auth schema when Postgres is configured without Redis, so they survive a restart. Every
/// single-use step is one conditional statement, so concurrent requests can't both win.
/// </summary>
internal sealed class PostgresTokenStore(IDbContextFactory<AuthDbContext> databases, TimeProvider time, AuthOptions options) : ITokenStore {
    private const int FamilyBatch = 500;

    private DateTimeOffset Now => time.GetUtcNow().ToUniversalTime();

    public async ValueTask<AccessTokenGrant?> FindAccessAsync(string tokenHash, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = Now;
            var json = await db.AccessTokens.AsNoTracking()
                .Where(a => a.Hash == tokenHash && a.ExpiresAt > now
                    && !db.RevokedFamilies.Any(f => f.FamilyId == a.FamilyId && f.ExpiresAt > now))
                .Select(a => a.Grant)
                .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            return json is null ? null : JsonSerializer.Deserialize(json, AuthJsonContext.Default.AccessTokenGrant);
        }
    }

    public async ValueTask StoreAccessAsync(string tokenHash, AccessTokenGrant grant, RefreshGrant? family, CancellationToken cancellationToken) {
        if (grant.ExpiresAt <= Now) {
            return;
        }
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            db.AccessTokens.Add(new AccessTokenRecord {
                Hash = tokenHash,
                FamilyId = family?.FamilyId,
                Subject = family?.Subject,
                Grant = JsonSerializer.Serialize(grant, AuthJsonContext.Default.AccessTokenGrant),
                ExpiresAt = grant.ExpiresAt.ToUniversalTime(),
            });
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask RemoveAccessAsync(string tokenHash, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            await db.AccessTokens.Where(a => a.Hash == tokenHash).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask<RefreshGrant?> FindRefreshAsync(string tokenHash, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = Now;
            var json = await db.RefreshTokens.AsNoTracking().Where(r => r.Hash == tokenHash && r.SpentUntil == null && r.ExpiresAt > now)
                .Where(r => !db.RevokedFamilies.Any(f => f.FamilyId == r.FamilyId && f.ExpiresAt > now))
                .Select(r => r.Grant).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            return json is null ? null : JsonSerializer.Deserialize(json, AuthJsonContext.Default.RefreshGrant);
        }
    }

    public async ValueTask StoreRefreshAsync(string tokenHash, RefreshGrant grant, CancellationToken cancellationToken) {
        if (grant.ExpiresAt <= Now) {
            return;
        }
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            db.RefreshTokens.Add(new RefreshTokenRecord {
                Hash = tokenHash,
                FamilyId = grant.FamilyId,
                Subject = grant.Subject,
                Grant = JsonSerializer.Serialize(grant, AuthJsonContext.Default.RefreshGrant),
                ExpiresAt = grant.ExpiresAt.ToUniversalTime(),
            });
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask<RefreshRedemption> RedeemRefreshAsync(string tokenHash, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = Now;
            var row = await db.RefreshTokens.AsNoTracking().Where(r => r.Hash == tokenHash)
                .Select(r => new { r.Grant, r.ExpiresAt, r.SpentUntil, Revoked = db.RevokedFamilies.Any(f => f.FamilyId == r.FamilyId && f.ExpiresAt > now) })
                .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            if (row is null) {
                return new RefreshRedemption(RefreshRedemptionStatus.Unknown, null);
            }
            var grant = JsonSerializer.Deserialize(row.Grant, AuthJsonContext.Default.RefreshGrant);
            if (row.SpentUntil is { } spentUntil) {
                return spentUntil > now
                    ? new RefreshRedemption(RefreshRedemptionStatus.Reused, grant)
                    : new RefreshRedemption(RefreshRedemptionStatus.Unknown, null);
            }
            if (row.ExpiresAt <= now || row.Revoked) {
                return new RefreshRedemption(RefreshRedemptionStatus.Unknown, null);
            }
            var until = now + options.SessionMaxLifetime;
            var spent = await db.RefreshTokens
                .Where(r => r.Hash == tokenHash && r.SpentUntil == null && r.ExpiresAt > now
                    && !db.RevokedFamilies.Any(f => f.FamilyId == r.FamilyId && f.ExpiresAt > now))
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.SpentUntil, until), cancellationToken).ConfigureAwait(false);
            return spent == 1
                ? new RefreshRedemption(RefreshRedemptionStatus.Redeemed, grant)
                : await LoserAsync(db, tokenHash, grant, now, cancellationToken).ConfigureAwait(false);
        }
    }

    // Lost the race to another redemption (a replay), or the family was revoked in between.
    private static async Task<RefreshRedemption> LoserAsync(AuthDbContext db, string tokenHash, RefreshGrant? grant, DateTimeOffset now,
        CancellationToken cancellationToken) =>
        await db.RefreshTokens.AnyAsync(r => r.Hash == tokenHash && r.SpentUntil > now, cancellationToken).ConfigureAwait(false)
            ? new RefreshRedemption(RefreshRedemptionStatus.Reused, grant)
            : new RefreshRedemption(RefreshRedemptionStatus.Unknown, null);

    public async ValueTask<IReadOnlyList<string>> RemoveFamilyAsync(string familyId, CancellationToken cancellationToken) {
        var until = Now + options.SessionMaxLifetime;
        await UpsertAsync(
            db => db.RevokedFamilies.Where(f => f.FamilyId == familyId).ExecuteUpdateAsync(u => u.SetProperty(f => f.ExpiresAt, until), cancellationToken),
            db => db.RevokedFamilies.Add(new RevokedFamilyRecord { FamilyId = familyId, ExpiresAt = until }),
            cancellationToken).ConfigureAwait(false);
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var removed = new List<string>();
            while (true) {
                var batch = await db.AccessTokens.Where(a => a.FamilyId == familyId).Select(a => a.Hash).Take(FamilyBatch)
                    .ToListAsync(cancellationToken).ConfigureAwait(false);
                if (batch.Count == 0) {
                    break;
                }
                await db.AccessTokens.Where(a => batch.Contains(a.Hash)).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
                removed.AddRange(batch);
            }
            // Spent rows stay: they are the replay markers that revoke a family if an old refresh token comes back.
            await db.RefreshTokens.Where(r => r.FamilyId == familyId && r.SpentUntil == null).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            return removed;
        }
    }

    public async ValueTask<RefreshGrant?> CurrentRefreshAsync(string familyId, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = Now;
            var json = await db.RefreshTokens.AsNoTracking().Where(r => r.FamilyId == familyId && r.SpentUntil == null && r.ExpiresAt > now)
                .Where(r => !db.RevokedFamilies.Any(f => f.FamilyId == familyId && f.ExpiresAt > now))
                .OrderByDescending(r => r.ExpiresAt).Select(r => r.Grant).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            return json is null ? null : JsonSerializer.Deserialize(json, AuthJsonContext.Default.RefreshGrant);
        }
    }

    public async ValueTask<IReadOnlyList<string>> FamiliesOfAsync(string subject, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = Now;
            return await db.RefreshTokens.Where(r => r.Subject == subject && r.SpentUntil == null && r.ExpiresAt > now).Select(r => r.FamilyId)
                .Union(db.AccessTokens.Where(a => a.Subject == subject && a.FamilyId != null && a.ExpiresAt > now).Select(a => a.FamilyId!))
                .Where(id => !db.RevokedFamilies.Any(f => f.FamilyId == id && f.ExpiresAt > now))
                .ToListAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask<IReadOnlyList<string>> SubjectsAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = Now;
            return await db.RefreshTokens.Where(r => r.SpentUntil == null && r.ExpiresAt > now).Select(r => r.Subject)
                .Union(db.AccessTokens.Where(a => a.Subject != null && a.ExpiresAt > now).Select(a => a.Subject!))
                .ToListAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask StoreCodeAsync(string codeHash, AuthorizationCodeGrant grant, CancellationToken cancellationToken) {
        if (grant.ExpiresAt <= Now) {
            return;
        }
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            db.AuthorizationCodes.Add(new AuthorizationCodeRecord {
                Hash = codeHash,
                Grant = JsonSerializer.Serialize(grant, AuthJsonContext.Default.AuthorizationCodeGrant),
                ExpiresAt = grant.ExpiresAt.ToUniversalTime(),
            });
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask<AuthorizationCodeGrant?> TakeCodeAsync(string codeHash, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var row = await db.AuthorizationCodes.AsNoTracking().Where(c => c.Hash == codeHash)
                .Select(c => new { c.Grant, c.ExpiresAt }).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            if (row is null
                || await db.AuthorizationCodes.Where(c => c.Hash == codeHash).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false) != 1
                || row.ExpiresAt <= Now) {
                return null;
            }
            return JsonSerializer.Deserialize(row.Grant, AuthJsonContext.Default.AuthorizationCodeGrant);
        }
    }

    public async ValueTask<bool> HasConsentAsync(string subject, string clientId, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var key = InMemoryTokenStore.ConsentKey(subject, clientId);
            var now = Now;
            return await db.Consents.AnyAsync(c => c.Key == key && c.ExpiresAt > now, cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask StoreConsentAsync(string subject, string clientId, TimeSpan lifetime, CancellationToken cancellationToken) {
        var key = InMemoryTokenStore.ConsentKey(subject, clientId);
        var until = Now + lifetime;
        await UpsertAsync(
            db => db.Consents.Where(c => c.Key == key).ExecuteUpdateAsync(u => u.SetProperty(c => c.ExpiresAt, until), cancellationToken),
            db => db.Consents.Add(new ConsentRecord { Key = key, ExpiresAt = until }),
            cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask MarkSignedOutAsync(string subject, DateTimeOffset at, TimeSpan keep, CancellationToken cancellationToken) {
        var utc = at.ToUniversalTime();
        var until = Now + keep;
        await UpsertAsync(
            db => db.SignedOut.Where(s => s.Subject == subject)
                .ExecuteUpdateAsync(u => u.SetProperty(s => s.At, utc).SetProperty(s => s.ExpiresAt, until), cancellationToken),
            db => db.SignedOut.Add(new SignedOutRecord { Subject = subject, At = utc, ExpiresAt = until }),
            cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<DateTimeOffset?> SignedOutAtAsync(string subject, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = Now;
            return await db.SignedOut.Where(s => s.Subject == subject && s.ExpiresAt > now).Select(s => (DateTimeOffset?)s.At)
                .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task UpsertAsync(Func<AuthDbContext, Task<int>> update, Action<AuthDbContext> insert, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            if (await update(db).ConfigureAwait(false) > 0) {
                return;
            }
            insert(db);
            try {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            } catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation }) {
                db.ChangeTracker.Clear();
                await update(db).ConfigureAwait(false);
            }
        }
    }
}

/// <summary>Registered clients in the Auth schema when Postgres is configured without Redis.</summary>
internal sealed class PostgresClientStore(IDbContextFactory<AuthDbContext> databases, TimeProvider time) : IClientStore {
    public async ValueTask<RegisteredClient?> FindAsync(string clientId, TimeSpan slidingLifetime, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = time.GetUtcNow().ToUniversalTime();
            var until = now + slidingLifetime;
            if (await db.RegisteredClients.Where(c => c.ClientId == clientId && c.ExpiresAt > now)
                    .ExecuteUpdateAsync(u => u.SetProperty(c => c.ExpiresAt, until), cancellationToken).ConfigureAwait(false) == 0) {
                return null;
            }
            var json = await db.RegisteredClients.AsNoTracking().Where(c => c.ClientId == clientId).Select(c => c.Client)
                .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            return json is null ? null : JsonSerializer.Deserialize(json, AuthJsonContext.Default.RegisteredClient);
        }
    }

    public async ValueTask StoreAsync(RegisteredClient client, TimeSpan lifetime, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            db.RegisteredClients.Add(new RegisteredClientRecord {
                ClientId = client.ClientId,
                Client = JsonSerializer.Serialize(client, AuthJsonContext.Default.RegisteredClient),
                ExpiresAt = time.GetUtcNow().ToUniversalTime() + lifetime,
            });
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}
