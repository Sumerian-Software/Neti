using System.ComponentModel;

namespace Neti.Modules.Auth;

/// <summary>A refresh token's grant. Every refresh token descends from one authorization and shares its family.</summary>
public sealed record RefreshGrant(
    string Subject,
    string ClientId,
    IReadOnlyList<string> Scopes,
    Uri Resource,
    string FamilyId,
    DateTimeOffset FamilyExpiresAt,
    DateTimeOffset ExpiresAt,
    string? Name = null,
    DateTimeOffset? StartedAt = null,
    DateTimeOffset? IssuedAt = null,
    string? Device = null,
    string? Address = null);

/// <summary>What an authorization code was issued for, bound to the client's PKCE challenge and redirect URI.</summary>
[ImmutableObject(true)]
public sealed record AuthorizationCodeGrant(
    string Subject,
    string ClientId,
    Uri RedirectUri,
    string CodeChallenge,
    IReadOnlyList<string> Scopes,
    Uri Resource,
    DateTimeOffset ExpiresAt,
    string? Name = null);

/// <summary>How redeeming a refresh token went.</summary>
public enum RefreshRedemptionStatus {
    /// <summary>Never issued, or expired.</summary>
    Unknown,

    /// <summary>Valid; it is now spent.</summary>
    Redeemed,

    /// <summary>Already spent once: a replay, so its family must be revoked.</summary>
    Reused,
}

/// <summary>Result of redeeming a refresh token.</summary>
public readonly record struct RefreshRedemption(RefreshRedemptionStatus Status, RefreshGrant? Grant);
