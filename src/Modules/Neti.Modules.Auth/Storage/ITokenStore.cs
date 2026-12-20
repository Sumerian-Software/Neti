namespace Neti.Modules.Auth;

/// <summary>
/// Access tokens, refresh tokens and authorization codes, each keyed by the hash of the token,
/// never the token. Public only so Wolverine's generated handlers can take it.
/// </summary>
public interface ITokenStore {
    /// <summary>The access grant for a token hash, or null.</summary>
    ValueTask<AccessTokenGrant?> FindAccessAsync(string tokenHash, CancellationToken cancellationToken);

    /// <summary>Stores an access grant until it expires, as a member of a family when it has one.</summary>
    ValueTask StoreAccessAsync(string tokenHash, AccessTokenGrant grant, RefreshGrant? family, CancellationToken cancellationToken);

    /// <summary>Removes one access grant.</summary>
    ValueTask RemoveAccessAsync(string tokenHash, CancellationToken cancellationToken);

    /// <summary>The refresh grant for a token hash without spending it, or null.</summary>
    ValueTask<RefreshGrant?> FindRefreshAsync(string tokenHash, CancellationToken cancellationToken);

    /// <summary>Stores a refresh grant as a member of its family.</summary>
    ValueTask StoreRefreshAsync(string tokenHash, RefreshGrant grant, CancellationToken cancellationToken);

    /// <summary>Spends a refresh token atomically: of two concurrent redemptions only one succeeds.</summary>
    ValueTask<RefreshRedemption> RedeemRefreshAsync(string tokenHash, CancellationToken cancellationToken);

    /// <summary>
    /// Removes every token of a family and returns the access token hashes removed. The family stays revoked, so a token
    /// saved for it afterwards, such as by a refresh that won a race with a replay, is refused too.
    /// </summary>
    ValueTask<IReadOnlyList<string>> RemoveFamilyAsync(string familyId, CancellationToken cancellationToken);

    /// <summary>The newest unspent refresh grant of a family, or null.</summary>
    ValueTask<RefreshGrant?> CurrentRefreshAsync(string familyId, CancellationToken cancellationToken);

    /// <summary>The families of a subject that still hold an unexpired token.</summary>
    ValueTask<IReadOnlyList<string>> FamiliesOfAsync(string subject, CancellationToken cancellationToken);

    /// <summary>Every subject with a family that still holds an unexpired token.</summary>
    ValueTask<IReadOnlyList<string>> SubjectsAsync(CancellationToken cancellationToken);

    /// <summary>Stores an authorization code until it expires.</summary>
    ValueTask StoreCodeAsync(string codeHash, AuthorizationCodeGrant grant, CancellationToken cancellationToken);

    /// <summary>Takes an authorization code atomically, so it can be redeemed once.</summary>
    ValueTask<AuthorizationCodeGrant?> TakeCodeAsync(string codeHash, CancellationToken cancellationToken);

    /// <summary>Whether the subject has approved the client and the approval has not expired.</summary>
    ValueTask<bool> HasConsentAsync(string subject, string clientId, CancellationToken cancellationToken);

    /// <summary>Remembers that the subject approved the client.</summary>
    ValueTask StoreConsentAsync(string subject, string clientId, TimeSpan lifetime, CancellationToken cancellationToken);

    /// <summary>Records that the subject was signed out everywhere; browser sessions from before then stop working.</summary>
    ValueTask MarkSignedOutAsync(string subject, DateTimeOffset at, TimeSpan keep, CancellationToken cancellationToken);

    /// <summary>When the subject was last signed out everywhere, or null.</summary>
    ValueTask<DateTimeOffset?> SignedOutAtAsync(string subject, CancellationToken cancellationToken);
}
