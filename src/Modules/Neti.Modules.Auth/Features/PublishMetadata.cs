using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

namespace Neti.Modules.Auth;

/// <summary>
/// The discovery documents: protected resource metadata always, authorization server metadata only when an
/// identity provider makes /authorize usable.
/// </summary>
internal static class PublishMetadata {
    public static void Map(IEndpointRouteBuilder endpoints, bool authorizeAvailable) {
        var resourceMetadata = (IOptions<AuthOptions> options) =>
            Results.Json(ProtectedResourceMetadata.From(options.Value), AuthJsonContext.Default.ProtectedResourceMetadata);
        endpoints.MapGet(ProtectedResourceMetadata.Path, resourceMetadata).AllowAnonymous();
        endpoints.MapGet(ProtectedResourceMetadata.Path + "/mcp", resourceMetadata).AllowAnonymous();
        if (authorizeAvailable) {
            endpoints.MapGet(AuthorizationServerMetadata.Path, (IOptions<AuthOptions> options) =>
                    Results.Json(AuthorizationServerMetadata.From(options.Value), AuthJsonContext.Default.AuthorizationServerMetadata))
                .AllowAnonymous();
        }
    }
}

/// <summary>OAuth 2.0 Authorization Server Metadata (RFC 8414). Served only when an identity provider makes /authorize usable.</summary>
internal sealed record AuthorizationServerMetadata(
    [property: JsonPropertyName("issuer")] string Issuer,
    [property: JsonPropertyName("authorization_endpoint")] Uri AuthorizationEndpoint,
    [property: JsonPropertyName("token_endpoint")] Uri TokenEndpoint,
    [property: JsonPropertyName("revocation_endpoint")] Uri RevocationEndpoint,
    [property: JsonPropertyName("response_types_supported")] IReadOnlyList<string> ResponseTypesSupported,
    [property: JsonPropertyName("grant_types_supported")] IReadOnlyList<string> GrantTypesSupported,
    [property: JsonPropertyName("code_challenge_methods_supported")] IReadOnlyList<string> CodeChallengeMethodsSupported,
    [property: JsonPropertyName("token_endpoint_auth_methods_supported")] IReadOnlyList<string> TokenEndpointAuthMethodsSupported,
    [property: JsonPropertyName("revocation_endpoint_auth_methods_supported")] IReadOnlyList<string> RevocationEndpointAuthMethodsSupported,
    [property: JsonPropertyName("scopes_supported")] IReadOnlyList<string> ScopesSupported,
    [property: JsonPropertyName("authorization_response_iss_parameter_supported")] bool AuthorizationResponseIssParameterSupported,
    [property: JsonPropertyName("registration_endpoint"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Uri? RegistrationEndpoint,
    [property: JsonPropertyName("client_id_metadata_document_supported")] bool ClientIdMetadataDocumentSupported) {
    public const string Path = "/.well-known/oauth-authorization-server";

    public static AuthorizationServerMetadata From(AuthOptions o) {
        string[] authMethods = ["client_secret_basic", "client_secret_post", "none"];
        return new(
            o.IssuerId,
            new Uri(o.IssuerUri, Authorize.Path.TrimStart('/')),
            new Uri(o.IssuerUri, global::Neti.Modules.Auth.IssueToken.Path.TrimStart('/')),
            new Uri(o.IssuerUri, global::Neti.Modules.Auth.RevokeToken.Path.TrimStart('/')),
            ["code"],
            [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.ClientCredentials],
            ["S256"],
            authMethods,
            authMethods,
            [AuthOptions.McpScope],
            true,
            o.Registration.Enabled ? new Uri(o.IssuerUri, global::Neti.Modules.Auth.RegisterClient.Path.TrimStart('/')) : null,
            o.ClientMetadataDocuments.Enabled);
    }
}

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
