using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Options;

namespace Neti.Modules.Auth;

internal enum TokenRejection {
    None,
    Unknown,
    Expired,
    WrongAudience,
}

internal sealed class AccessTokenValidator(
    ITokenStore store,
    HybridCache cache,
    TimeProvider time,
    IOptions<AuthOptions> options) {
    private const string KeyPrefix = "neti:auth:token:";
    private readonly AuthOptions _options = options.Value;

    public static string CacheKey(string tokenHash) => KeyPrefix + tokenHash;

    public async ValueTask<(AccessTokenGrant? Grant, TokenRejection Rejection)> ValidateAsync(
        string token, CancellationToken cancellationToken) {
        var hash = TokenHash.Compute(token);
        var entry = new HybridCacheEntryOptions {
            Expiration = _options.TokenCacheDuration,
            LocalCacheExpiration = _options.TokenCacheDuration,
        };
        var grant = await cache.GetOrCreateAsync(
            CacheKey(hash),
            (store, hash),
            static (state, ct) => state.store.FindAccessAsync(state.hash, ct),
            entry,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (grant is null) {
            return (null, TokenRejection.Unknown);
        }
        if (grant.ExpiresAt <= time.GetUtcNow()) {
            return (null, TokenRejection.Expired);
        }
        if (grant.Resource != _options.McpResource) {
            return (null, TokenRejection.WrongAudience);
        }
        return (grant, TokenRejection.None);
    }
}
