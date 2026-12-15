using System.Text.Json.Serialization;

namespace Neti.Modules.Auth;

/// <summary>OAuth 2.0 Protected Resource Metadata (RFC 9728), which MCP clients use to find the authorization server.</summary>
internal sealed record ProtectedResourceMetadata(
    [property: JsonPropertyName("resource")] Uri Resource,
    [property: JsonPropertyName("authorization_servers")] IReadOnlyList<string> AuthorizationServers,
    [property: JsonPropertyName("scopes_supported")] IReadOnlyList<string> ScopesSupported,
    [property: JsonPropertyName("bearer_methods_supported")] IReadOnlyList<string> BearerMethodsSupported) {
    public const string Path = "/.well-known/oauth-protected-resource";

    public static ProtectedResourceMetadata From(AuthOptions options) =>
        new(options.McpResource, [options.IssuerId], [AuthOptions.McpScope], ["header"]);
}

[JsonSerializable(typeof(ProtectedResourceMetadata))]
[JsonSerializable(typeof(AccessTokenGrant))]
[JsonSerializable(typeof(RefreshGrant))]
[JsonSerializable(typeof(AuthorizationCodeGrant))]
[JsonSerializable(typeof(TokenResponse))]
[JsonSerializable(typeof(OAuthError))]
[JsonSerializable(typeof(AuthorizationServerMetadata))]
[JsonSerializable(typeof(RegisteredClient))]
[JsonSerializable(typeof(ClientRegistrationRequest))]
[JsonSerializable(typeof(ClientRegistrationResponse))]
[JsonSerializable(typeof(ClientMetadataDocument))]
[JsonSerializable(typeof(ResolvedClientMetadata))]
internal sealed partial class AuthJsonContext : JsonSerializerContext;
