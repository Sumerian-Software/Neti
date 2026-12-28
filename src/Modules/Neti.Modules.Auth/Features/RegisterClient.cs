using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using Neti.Abstractions.Audit;

namespace Neti.Modules.Auth;

internal sealed record ClientRegistrationRequest(
    [property: JsonPropertyName("redirect_uris")] IReadOnlyList<string>? RedirectUris,
    [property: JsonPropertyName("client_name")] string? ClientName,
    [property: JsonPropertyName("token_endpoint_auth_method")] string? TokenEndpointAuthMethod,
    [property: JsonPropertyName("grant_types")] IReadOnlyList<string>? GrantTypes,
    [property: JsonPropertyName("response_types")] IReadOnlyList<string>? ResponseTypes);

internal sealed record ClientRegistrationResponse(
    [property: JsonPropertyName("client_id")] string ClientId,
    [property: JsonPropertyName("client_id_issued_at")] long ClientIdIssuedAt,
    [property: JsonPropertyName("client_secret"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ClientSecret,
    [property: JsonPropertyName("client_secret_expires_at"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? ClientSecretExpiresAt,
    [property: JsonPropertyName("client_name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ClientName,
    [property: JsonPropertyName("redirect_uris")] IReadOnlyList<string> RedirectUris,
    [property: JsonPropertyName("grant_types")] IReadOnlyList<string> GrantTypes,
    [property: JsonPropertyName("response_types")] IReadOnlyList<string> ResponseTypes,
    [property: JsonPropertyName("token_endpoint_auth_method")] string TokenEndpointAuthMethod);

/// <summary>
/// Dynamic Client Registration (RFC 7591). Never open: registrations need the initial access token, or may only
/// use allowlisted redirect URIs, and every registered client must get the user's consent before a code is issued.
/// </summary>
internal static class RegisterClient {
    public static void Map(IEndpointRouteBuilder endpoints) =>
        endpoints.MapPost(Path, HandleAsync)
            .AllowAnonymous()
            .DisableAntiforgery()
            .RequireRateLimiting(AuthModule.RegisterRateLimitPolicy);

    public const string Path = "/register";
    private const int MaxRedirectUris = 10;
    private const int MaxNameLength = 100;
    private static readonly string[] AuthMethods = ["none", "client_secret_basic", "client_secret_post"];

    public static async Task<IResult> HandleAsync(
        HttpContext http, IClientStore store, IAuditWriter audit, TimeProvider time, IOptions<AuthOptions> options) {
        var ct = http.RequestAborted;
        var settings = options.Value.Registration;
        OAuthResponses.NoStore(http);

        if (!string.IsNullOrEmpty(settings.InitialAccessToken) && !HasInitialAccessToken(http.Request, settings.InitialAccessToken)) {
            await Denied(audit, "invalid_initial_access_token", ct).ConfigureAwait(false);
            http.Response.Headers[HeaderNames.WWWAuthenticate] = "Bearer error=\"invalid_token\"";
            return Results.Json(new OAuthError("invalid_token", "a valid initial access token is required"),
                AuthJsonContext.Default.OAuthError, statusCode: StatusCodes.Status401Unauthorized);
        }

        ClientRegistrationRequest? request;
        try {
            request = await http.Request.ReadFromJsonAsync(AuthJsonContext.Default.ClientRegistrationRequest, ct).ConfigureAwait(false);
        } catch (Exception ex) when (ex is JsonException or InvalidOperationException) {
            request = null;
        }
        if (request is null) {
            return await Fail(audit, "invalid_client_metadata", "expected a JSON client metadata document", ct).ConfigureAwait(false);
        }

        if (request.RedirectUris is not { Count: > 0 and <= MaxRedirectUris } redirectUris) {
            return await Fail(audit, "invalid_redirect_uri", $"redirect_uris must list 1 to {MaxRedirectUris} URIs", ct)
                .ConfigureAwait(false);
        }
        foreach (var redirect in redirectUris) {
            if (!Uri.TryCreate(redirect, UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.Fragment)
                || !settings.IsAllowedRedirect(uri)) {
                return await Fail(audit, "invalid_redirect_uri", $"redirect URI is not allowed: {redirect}", ct).ConfigureAwait(false);
            }
        }

        // RFC 7591 lets the server leave out what it doesn't offer, as long as the response says what was registered.
        List<string> grantTypes = request.GrantTypes is { Count: > 0 } requested
            ? [.. requested.Where(OAuthClient.InteractiveGrants.Contains).Distinct(StringComparer.Ordinal)]
            : [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken];
        if (!grantTypes.Contains(GrantTypes.AuthorizationCode)) {
            return await Fail(audit, "invalid_client_metadata", "grant_types must include authorization_code", ct)
                .ConfigureAwait(false);
        }
        if (request.ResponseTypes is { Count: > 0 } responseTypes && responseTypes.Any(r => r != "code")) {
            return await Fail(audit, "invalid_client_metadata", "response_types must be code", ct).ConfigureAwait(false);
        }
        var authMethod = request.TokenEndpointAuthMethod ?? "client_secret_basic";
        if (!AuthMethods.Contains(authMethod, StringComparer.Ordinal)) {
            return await Fail(audit, "invalid_client_metadata", "token_endpoint_auth_method must be none, client_secret_basic or client_secret_post", ct)
                .ConfigureAwait(false);
        }

        var name = CleanName(request.ClientName);
        string? secret = authMethod == "none" ? null : TokenIssuer.NewToken("neti_cs_");
        var now = time.GetUtcNow();
        var client = new RegisteredClient(
            RegisteredClient.IdPrefix + Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(18)),
            name,
            redirectUris,
            secret is null ? null : TokenHash.Compute(secret),
            now);
        await store.StoreAsync(client, settings.UnusedClientLifetime, ct).ConfigureAwait(false);

        await audit.WriteAsync(new AuditEvent {
            Action = "auth.client.registered",
            Outcome = AuditOutcome.Success,
            ClientId = client.ClientId,
            Target = name,
            Reason = string.Join(' ', redirectUris.Select(r => new Uri(r).Authority)),
        }, ct).ConfigureAwait(false);

        return Results.Json(new ClientRegistrationResponse(
            client.ClientId,
            now.ToUnixTimeSeconds(),
            secret,
            secret is null ? null : 0,
            name,
            redirectUris,
            grantTypes,
            ["code"],
            authMethod), AuthJsonContext.Default.ClientRegistrationResponse, statusCode: StatusCodes.Status201Created);
    }

    private static bool HasInitialAccessToken(HttpRequest request, string expected) {
        string? header = request.Headers.Authorization;
        if (header is null || !header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) {
            return false;
        }
        return CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(Encoding.UTF8.GetBytes(header[7..].Trim())), SHA256.HashData(Encoding.UTF8.GetBytes(expected)));
    }

    private static string? CleanName(string? name) {
        if (string.IsNullOrWhiteSpace(name)) {
            return null;
        }
        var cleaned = new string(name.Where(c => !char.IsControl(c) && char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format)
            .ToArray()).Trim();
        return cleaned.Length == 0 ? null : cleaned[..Math.Min(cleaned.Length, MaxNameLength)];
    }

    private static async Task<IResult> Fail(IAuditWriter audit, string error, string description, CancellationToken ct) {
        await Denied(audit, error, ct).ConfigureAwait(false);
        return Results.Json(new OAuthError(error, description), AuthJsonContext.Default.OAuthError,
            statusCode: StatusCodes.Status400BadRequest);
    }

    private static ValueTask Denied(IAuditWriter audit, string reason, CancellationToken ct) =>
        audit.WriteAsync(new AuditEvent { Action = "auth.client.register.denied", Outcome = AuditOutcome.Denied, Reason = reason }, ct);
}
