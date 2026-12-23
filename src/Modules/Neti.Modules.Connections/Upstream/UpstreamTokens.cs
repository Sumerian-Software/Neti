using System.Diagnostics.CodeAnalysis;
using System.Net.Http.Headers;
using System.Text;

namespace Neti.Modules.Connections;

/// <summary>How Neti identifies itself to a backend's authorization server.</summary>
internal sealed record UpstreamClient(string Kind, string ClientId, string? Secret, string AuthMethod);

internal static class ClientKinds {
    public const string Configured = "configured";
    public const string MetadataDocument = "cimd";
    public const string Registered = "dcr";
}

internal static class AuthMethods {
    public const string None = "none";
    public const string Basic = "client_secret_basic";
    public const string Post = "client_secret_post";

    /// <summary>Basic is the RFC 8414 default when the server lists no methods.</summary>
    public static string ForSecret(IReadOnlyList<string> supported) =>
        supported.Count == 0 || supported.Contains(Basic, StringComparer.Ordinal) ? Basic
        : supported.Contains(Post, StringComparer.Ordinal) ? Post
        : Basic;
}

internal sealed record UpstreamTokenResponse(string AccessToken, string? RefreshToken, TimeSpan? ExpiresIn, string? Scope);

/// <summary>The authorization server answered with an OAuth error.</summary>
[SuppressMessage("Design", "CA1032:Implement standard exception constructors", Justification = "Internal; always built from an OAuth error.")]
[SuppressMessage("Design", "CA1064:Exceptions should be public", Justification = "Never leaves the module.")]
internal sealed class UpstreamTokenException(string error, string? description)
    : Exception($"{error}{(description is null ? "" : $": {description}")}") {
    public string Error { get; } = error;

    /// <summary>The grant or the client is no longer accepted: retrying cannot help, the user has to connect again.</summary>
    public bool GrantRefused => Error is "invalid_grant" or "invalid_client" or "unauthorized_client";
}

internal sealed class UpstreamTokens(UpstreamHttp http) {
    public async Task<UpstreamTokenResponse> RequestAsync(
        Uri tokenEndpoint, UpstreamClient client, IDictionary<string, string> parameters, CancellationToken cancellationToken,
        bool chosenByAdministrator = false) {
        using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint) { Content = Form(client, parameters) };
        Authenticate(request, client);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var response = await (chosenByAdministrator ? http.BackendClient : http.Client).SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        var body = await http.ReadJsonAsync(response, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode) {
            if (body is { } error && UpstreamHttp.String(error, "error") is { } code) {
                throw new UpstreamTokenException(code, UpstreamHttp.String(error, "error_description"));
            }
            throw new HttpRequestException($"Token endpoint answered {(int)response.StatusCode}.", null, response.StatusCode);
        }
        if (body is not { } json || UpstreamHttp.String(json, "access_token") is not { Length: > 0 } accessToken) {
            throw new UpstreamException("The authorization server's token response has no access token.");
        }
        if (!string.Equals(UpstreamHttp.String(json, "token_type"), "Bearer", StringComparison.OrdinalIgnoreCase)) {
            throw new UpstreamException("The authorization server issued a token type other than Bearer.");
        }
        TimeSpan? expiresIn = json.TryGetProperty("expires_in", out var expires) && expires.TryGetInt64(out var seconds) && seconds > 0
            ? TimeSpan.FromSeconds(seconds)
            : null;
        return new UpstreamTokenResponse(accessToken, UpstreamHttp.String(json, "refresh_token"), expiresIn, UpstreamHttp.String(json, "scope"));
    }

    /// <summary>RFC 7009. Best effort: a failure leaves the token to expire.</summary>
    public async Task RevokeAsync(Uri endpoint, UpstreamClient client, string token, string hint, CancellationToken cancellationToken) {
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) {
            Content = Form(client, new Dictionary<string, string> { ["token"] = token, ["token_type_hint"] = hint }),
        };
        Authenticate(request, client);
        using var response = await http.Client.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private static FormUrlEncodedContent Form(UpstreamClient client, IDictionary<string, string> parameters) {
        var form = new Dictionary<string, string>(parameters, StringComparer.Ordinal);
        if (client.AuthMethod != AuthMethods.Basic) {
            form["client_id"] = client.ClientId;
        }
        if (client.AuthMethod == AuthMethods.Post && client.Secret is not null) {
            form["client_secret"] = client.Secret;
        }
        return new FormUrlEncodedContent(form);
    }

    /// <summary>RFC 6749 section 2.3.1: id and secret are form-encoded before base64.</summary>
    private static void Authenticate(HttpRequestMessage request, UpstreamClient client) {
        if (client.AuthMethod == AuthMethods.Basic && client.Secret is not null) {
            var credentials = $"{Uri.EscapeDataString(client.ClientId)}:{Uri.EscapeDataString(client.Secret)}";
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(credentials)));
        }
    }
}
