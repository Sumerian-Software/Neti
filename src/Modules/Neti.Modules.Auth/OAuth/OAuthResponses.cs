using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace Neti.Modules.Auth;

internal sealed record OAuthError(
    [property: JsonPropertyName("error")] string Error,
    [property: JsonPropertyName("error_description")] string Description);

internal sealed record TokenResponse(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("token_type")] string TokenType,
    [property: JsonPropertyName("expires_in")] long ExpiresIn,
    [property: JsonPropertyName("refresh_token"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RefreshToken,
    [property: JsonPropertyName("scope")] string Scope);

internal static class OAuthResponses {
    public static IResult Tokens(HttpContext http, IssuedTokens issued) {
        NoStore(http);
        return Results.Json(new TokenResponse(
            issued.AccessToken,
            "Bearer",
            (long)issued.ExpiresIn.TotalSeconds,
            issued.RefreshToken,
            string.Join(' ', issued.Scopes)), AuthJsonContext.Default.TokenResponse);
    }

    public static IResult Error(HttpContext http, OAuthError error, bool usedBasic = false) {
        NoStore(http);
        if (error.Error == "invalid_client") {
            if (usedBasic) {
                http.Response.Headers[HeaderNames.WWWAuthenticate] = "Basic realm=\"neti\"";
            }
            return Results.Json(error, AuthJsonContext.Default.OAuthError, statusCode: StatusCodes.Status401Unauthorized);
        }
        return Results.Json(error, AuthJsonContext.Default.OAuthError, statusCode: StatusCodes.Status400BadRequest);
    }

    public static IResult Error(HttpContext http, string error, string description) =>
        Error(http, new OAuthError(error, description));

    public static void NoStore(HttpContext http) {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers.Pragma = "no-cache";
    }
}
