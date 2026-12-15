using System.Buffers.Text;
using System.Collections.Frozen;
using System.ComponentModel;

namespace Neti.Modules.Auth;

/// <summary>A client that registered itself at /register. Public only so the token store can be shared with Wolverine handlers.</summary>
[ImmutableObject(true)]
public sealed record RegisteredClient(
    string ClientId,
    string? Name,
    IReadOnlyList<string> RedirectUris,
    string? SecretHash,
    DateTimeOffset IssuedAt) {
    /// <summary>Every registered client id starts with this, so lookups skip the store for anything else.</summary>
    public const string IdPrefix = "neti_dc_";

    internal OAuthClient ToClient() => new(
        ClientId,
        SecretHash is null ? null : Base64Url.DecodeFromChars(SecretHash),
        $"client:{ClientId}",
        OAuthClient.InteractiveGrants,
        OAuthClient.DefaultScopes,
        RedirectUris.ToFrozenSet(StringComparer.Ordinal),
        ClientSource.Dynamic,
        Name,
        RequiresConsent: true);
}
