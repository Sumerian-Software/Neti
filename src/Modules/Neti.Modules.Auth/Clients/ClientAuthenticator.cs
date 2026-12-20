using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace Neti.Modules.Auth;

internal readonly record struct ClientAuthentication(OAuthClient? Client, OAuthError? Error, bool UsedBasic);

/// <summary>client_secret_basic, client_secret_post, or a public client's bare client_id (RFC 6749 section 2.3).</summary>
internal sealed class ClientAuthenticator(ClientResolver clients) {
    public async ValueTask<ClientAuthentication> AuthenticateAsync(
        HttpRequest request, IFormCollection form, CancellationToken cancellationToken) {
        string? id = form["client_id"];
        string? secret = form["client_secret"];
        var usedBasic = false;

        if (AuthenticationHeaderValue.TryParse(request.Headers[HeaderNames.Authorization], out var header)
            && string.Equals(header.Scheme, "Basic", StringComparison.OrdinalIgnoreCase)) {
            if (secret is not null || !TryDecodeBasic(header.Parameter, out var basicId, out var basicSecret)
                || (id is not null && !string.Equals(id, basicId, StringComparison.Ordinal))) {
                return Fail("invalid_request", "use exactly one client authentication method", usedBasic: true);
            }
            (id, secret, usedBasic) = (basicId, basicSecret, true);
        }

        if (await clients.FindAsync(id, cancellationToken).ConfigureAwait(false) is not { } client) {
            return Fail("invalid_client", "unknown client", usedBasic);
        }
        if (client.IsConfidential) {
            if (string.IsNullOrEmpty(secret) || !ClientSecret.Matches(secret, client.SecretHash!)) {
                return Fail("invalid_client", "client authentication failed", usedBasic);
            }
        } else if (secret is not null) {
            return Fail("invalid_client", "public clients do not authenticate with a secret", usedBasic);
        }
        return new ClientAuthentication(client, null, usedBasic);
    }

    private static ClientAuthentication Fail(string error, string description, bool usedBasic) =>
        new(null, new OAuthError(error, description), usedBasic);

    private static bool TryDecodeBasic(string? parameter, out string id, out string secret) {
        (id, secret) = ("", "");
        if (string.IsNullOrEmpty(parameter)) {
            return false;
        }
        string decoded;
        try {
            decoded = Encoding.UTF8.GetString(Convert.FromBase64String(parameter));
        } catch (FormatException) {
            return false;
        }
        var colon = decoded.IndexOf(':', StringComparison.Ordinal);
        if (colon <= 0) {
            return false;
        }
        id = Uri.UnescapeDataString(decoded[..colon].Replace('+', ' '));
        secret = Uri.UnescapeDataString(decoded[(colon + 1)..].Replace('+', ' '));
        return true;
    }
}
