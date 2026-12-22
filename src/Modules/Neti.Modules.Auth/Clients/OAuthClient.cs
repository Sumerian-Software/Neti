using System.Collections.Frozen;
using System.Text.RegularExpressions;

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

internal sealed partial record OAuthClient(
    string ClientId,
    byte[]? SecretHash,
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

    /// <summary>
    /// Whether a code may be sent to <paramref name="redirectUri"/>: an exact registered URI, or a registered http loopback
    /// URI on any port (RFC 8252 section 7.3).
    /// </summary>
    public bool AllowsRedirect(string redirectUri) =>
        RedirectUris.Contains(redirectUri)
        || (WithoutLoopbackPort(redirectUri) is { } requested
            && RedirectUris.Any(r => string.Equals(WithoutLoopbackPort(r), requested, StringComparison.Ordinal)));

    // Works on the raw text because Uri normalizes paths and hosts, which would accept URIs that differ from the registered one.
    private static string? WithoutLoopbackPort(string uri) =>
        LoopbackUri().Match(uri) is { Success: true } match && Uri.TryCreate(uri, UriKind.Absolute, out _)
            ? match.Groups["origin"].Value + match.Groups["rest"].Value
            : null;

    [GeneratedRegex(@"^(?<origin>http://(?:localhost|127\.0\.0\.1|\[::1\]))(?::[0-9]{1,5})?(?<rest>(?:[/?][^#]*)?)\z", RegexOptions.CultureInvariant)]
    private static partial Regex LoopbackUri();

    public static OAuthClient From(OAuthClientOptions o) => new(
        o.ClientId,
        null,
        o.GrantTypes.ToFrozenSet(StringComparer.Ordinal),
        o.Scopes.Count == 0 ? DefaultScopes : o.Scopes.ToFrozenSet(StringComparer.Ordinal),
        o.RedirectUris.ToFrozenSet(StringComparer.Ordinal),
        ClientSource.Static,
        string.IsNullOrWhiteSpace(o.Name) ? null : o.Name,
        o.RequireConsent);
}
