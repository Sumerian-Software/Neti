using System.ComponentModel;
using System.Text.Json.Serialization;

namespace Neti.Modules.Auth;

internal sealed record ClientMetadataDocument(
    [property: JsonPropertyName("client_id")] string? ClientId,
    [property: JsonPropertyName("client_name")] string? ClientName,
    [property: JsonPropertyName("redirect_uris")] IReadOnlyList<string>? RedirectUris,
    [property: JsonPropertyName("token_endpoint_auth_method")] string? TokenEndpointAuthMethod,
    [property: JsonPropertyName("grant_types")] IReadOnlyList<string>? GrantTypes);

/// <summary>The cached outcome of resolving a metadata URL. Public only because HybridCache serializes it.</summary>
[ImmutableObject(true)]
public sealed record ResolvedClientMetadata(string? Name, IReadOnlyList<string>? RedirectUris, string? Failure);
