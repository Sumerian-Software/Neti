using System.ComponentModel;

namespace Neti.Modules.Auth;

/// <summary>What an access token was issued for. Stored under the token's hash, never the token itself.</summary>
// Lets HybridCache return the cached instance instead of deserializing a copy on every hit.
[ImmutableObject(true)]
public sealed record AccessTokenGrant(
    string Subject,
    string ClientId,
    IReadOnlyList<string> Scopes,
    Uri Resource,
    DateTimeOffset ExpiresAt,
    string? Name = null,
    string? FamilyId = null);
