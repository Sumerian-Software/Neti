using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Hybrid;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>
/// Revokes whole sessions (token families) by person or by sign-in provider. Public only so Wolverine's generated handlers can take it.
/// </summary>
public sealed class SessionRevoker {
    private readonly ITokenStore _store;
    private readonly HybridCache _cache;
    private readonly ProviderRegistry _providers;
    private readonly IDbContextFactory<AuthDbContext> _databases;

    internal SessionRevoker(ITokenStore store, HybridCache cache, ProviderRegistry providers, IDbContextFactory<AuthDbContext> databases) {
        _store = store;
        _cache = cache;
        _providers = providers;
        _databases = databases;
    }

    /// <summary>Revokes every session of a subject and returns how many there were.</summary>
    public async ValueTask<int> RevokeSubjectAsync(string subject, IMessageBus messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(messaging);
        var families = await _store.FamiliesOfAsync(subject, cancellationToken).ConfigureAwait(false);
        foreach (var familyId in families) {
            var accessHashes = await _store.RemoveFamilyAsync(familyId, cancellationToken).ConfigureAwait(false);
            foreach (var hash in accessHashes) {
                await _cache.RemoveAsync(AccessTokenValidator.CacheKey(hash), cancellationToken).ConfigureAwait(false);
                await messaging.PublishAsync(new AccessTokenRevoked(hash)).ConfigureAwait(false);
            }
        }
        return families.Count;
    }

    /// <summary>
    /// Revokes the sessions of everyone whose sign-in provider was removed or turned off, and returns the sessions revoked per subject.
    /// </summary>
    public async ValueTask<IReadOnlyDictionary<string, int>> RevokeRemovedProvidersAsync(IMessageBus messaging, CancellationToken cancellationToken) {
        var subjects = await _store.SubjectsAsync(cancellationToken).ConfigureAwait(false);
        var revoked = new Dictionary<string, int>(StringComparer.Ordinal);
        if (subjects.Count == 0) {
            return revoked;
        }
        var current = await ProviderNamesAsync(cancellationToken).ConfigureAwait(false);
        foreach (var subject in subjects.Where(s => !current.Contains(ProviderOf(s)))) {
            var count = await RevokeSubjectAsync(subject, messaging, cancellationToken).ConfigureAwait(false);
            if (count > 0) {
                revoked[subject] = count;
            }
        }
        return revoked;
    }

    internal async ValueTask<bool> ProviderExistsAsync(string subject, CancellationToken cancellationToken) {
        var name = ProviderOf(subject);
        if (_providers.Find(name) is not null) {
            return true;
        }
        // Providers added in the admin interface load in the background after start, so the database decides until then.
        var db = await _databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            return await db.Providers.AnyAsync(p => p.Name == name && p.Enabled, cancellationToken).ConfigureAwait(false);
        }
    }

    private async ValueTask<HashSet<string>> ProviderNamesAsync(CancellationToken cancellationToken) {
        var names = _providers.Configured.Select(p => p.Name).ToHashSet(StringComparer.Ordinal);
        var db = await _databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            names.UnionWith(await db.Providers.AsNoTracking().Where(p => p.Enabled).Select(p => p.Name).ToListAsync(cancellationToken).ConfigureAwait(false));
        }
        return names;
    }

    private static string ProviderOf(string subject) => subject.IndexOf(':', StringComparison.Ordinal) is > 0 and var at ? subject[..at] : "";
}
