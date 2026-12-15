using System.Buffers.Text;
using System.Collections.Frozen;

namespace Neti.Modules.Auth;

/// <summary>Where Neti learned about a client.</summary>
internal enum ClientSource {
    /// <summary>Listed in configuration by an administrator.</summary>
    Static,

    /// <summary>Registered itself at /register (RFC 7591).</summary>
    Dynamic,

    /// <summary>Its client_id is the URL of a metadata document its vendor hosts.</summary>
    Metadata,
}

internal sealed record OAuthClient(
    string ClientId,
    byte[]? SecretHash,
    string Subject,
    FrozenSet<string> GrantTypes,
    FrozenSet<string> Scopes,
    FrozenSet<string> RedirectUris,
    ClientSource Source,
    string? Name,
    bool RequiresConsent) {
    public static readonly FrozenSet<string> InteractiveGrants =
        new[] { Auth.GrantTypes.AuthorizationCode, Auth.GrantTypes.RefreshToken }.ToFrozenSet(StringComparer.Ordinal);

    public static readonly FrozenSet<string> DefaultScopes = new[] { AuthOptions.McpScope }.ToFrozenSet(StringComparer.Ordinal);

    public bool IsConfidential => SecretHash is not null;

    public string DisplayName => Name ?? ClientId;

    public static OAuthClient From(OAuthClientOptions o) => new(
        o.ClientId,
        string.IsNullOrEmpty(o.SecretHash) ? null : Base64Url.DecodeFromChars(o.SecretHash),
        string.IsNullOrWhiteSpace(o.Subject) ? $"client:{o.ClientId}" : o.Subject,
        o.GrantTypes.ToFrozenSet(StringComparer.Ordinal),
        o.Scopes.Count == 0 ? DefaultScopes : o.Scopes.ToFrozenSet(StringComparer.Ordinal),
        o.RedirectUris.ToFrozenSet(StringComparer.Ordinal),
        ClientSource.Static,
        string.IsNullOrWhiteSpace(o.Name) ? null : o.Name,
        o.RequireConsent);
}
