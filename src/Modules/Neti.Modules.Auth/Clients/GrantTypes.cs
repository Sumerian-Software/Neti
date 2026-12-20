namespace Neti.Modules.Auth;

internal static class GrantTypes {
    public const string AuthorizationCode = "authorization_code";
    public const string RefreshToken = "refresh_token";

    /// <summary>Refused: every caller is a person who signs in.</summary>
    public const string ClientCredentials = "client_credentials";
}
