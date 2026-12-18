using System.Buffers.Text;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;

namespace Neti.Modules.Auth;

internal sealed record IssuedTokens(string AccessToken, TimeSpan ExpiresIn, string? RefreshToken, IReadOnlyList<string> Scopes);

internal sealed class TokenIssuer(ITokenStore store, TimeProvider time, IOptions<AuthOptions> options) {
    private const string AccessPrefix = "neti_at_";
    private const string RefreshPrefix = "neti_rt_";
    private readonly AuthOptions _options = options.Value;

    /// <summary>An access token alone, for client_credentials.</summary>
    public async ValueTask<IssuedTokens> IssueAccessAsync(
        string subject, string clientId, IReadOnlyList<string> scopes, CancellationToken cancellationToken) {
        var access = NewToken(AccessPrefix);
        var grant = new AccessTokenGrant(subject, clientId, scopes, _options.McpResource,
            time.GetUtcNow() + _options.AccessTokenLifetime);
        await store.StoreAccessAsync(TokenHash.Compute(access), grant, null, cancellationToken).ConfigureAwait(false);
        return new IssuedTokens(access, _options.AccessTokenLifetime, null, scopes);
    }

    /// <summary>Access and refresh tokens. Starts a family unless <paramref name="previous"/> continues one.</summary>
    public async ValueTask<IssuedTokens> IssuePairAsync(
        string subject, string? name, string clientId, IReadOnlyList<string> scopes, RefreshGrant? previous, SignInDevice device,
        CancellationToken cancellationToken) {
        var now = time.GetUtcNow();
        var familyExpiresAt = previous?.FamilyExpiresAt ?? now + _options.SessionMaxLifetime;
        var refreshExpiresAt = Min(now + _options.RefreshTokenLifetime, familyExpiresAt);
        var refreshGrant = new RefreshGrant(subject, clientId, scopes, _options.McpResource,
            previous?.FamilyId ?? Guid.CreateVersion7().ToString("N"), familyExpiresAt, refreshExpiresAt, name,
            previous?.StartedAt ?? now, now, device.Label ?? previous?.Device, device.Address ?? previous?.Address);

        var access = NewToken(AccessPrefix);
        var accessExpiresAt = Min(now + _options.AccessTokenLifetime, familyExpiresAt);
        var accessGrant = new AccessTokenGrant(subject, clientId, scopes, _options.McpResource, accessExpiresAt, name);
        var refresh = NewToken(RefreshPrefix);

        await store.StoreRefreshAsync(TokenHash.Compute(refresh), refreshGrant, cancellationToken).ConfigureAwait(false);
        await store.StoreAccessAsync(TokenHash.Compute(access), accessGrant, refreshGrant, cancellationToken).ConfigureAwait(false);
        return new IssuedTokens(access, accessExpiresAt - now, refresh, scopes);
    }

    internal static string NewToken(string prefix) {
        Span<byte> bytes = stackalloc byte[32];
        RandomNumberGenerator.Fill(bytes);
        return prefix + Base64Url.EncodeToString(bytes);
    }

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;
}
