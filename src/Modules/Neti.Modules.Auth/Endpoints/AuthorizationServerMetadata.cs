using System.Text.Json.Serialization;

namespace Neti.Modules.Auth;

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
            new Uri(o.IssuerUri, AuthorizeEndpoint.Path.TrimStart('/')),
            new Uri(o.IssuerUri, global::Neti.Modules.Auth.TokenEndpoint.Path.TrimStart('/')),
            new Uri(o.IssuerUri, global::Neti.Modules.Auth.RevocationEndpoint.Path.TrimStart('/')),
            ["code"],
            [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.ClientCredentials],
            ["S256"],
            authMethods,
            authMethods,
            [AuthOptions.McpScope],
            true,
            o.Registration.Enabled ? new Uri(o.IssuerUri, global::Neti.Modules.Auth.RegistrationEndpoint.Path.TrimStart('/')) : null,
            o.ClientMetadataDocuments.Enabled);
    }
}
