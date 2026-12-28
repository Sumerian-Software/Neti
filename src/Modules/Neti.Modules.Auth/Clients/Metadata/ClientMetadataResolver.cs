using System.Collections.Frozen;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Neti.Modules.Auth;

/// <summary>Resolves Client ID Metadata Documents, cached, from allowlisted hosts only.</summary>
internal sealed partial class ClientMetadataResolver(
    IHttpClientFactory httpClients,
    HybridCache cache,
    IOptions<AuthOptions> options,
    ILogger<ClientMetadataResolver> logger) {
    private const string CacheKeyPrefix = "neti:auth:cimd:";

    public static bool LooksLikeMetadataUrl(string clientId) =>
        clientId.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

    public async ValueTask<ClientLookup> ResolveAsync(string clientId, CancellationToken cancellationToken) {
        var settings = options.Value.ClientMetadataDocuments;
        if (Refusal(clientId, settings) is { } refusal) {
            LogRefused(logger, clientId, refusal);
            return new(null, refusal);
        }

        var resolved = await cache.GetOrCreateAsync(
            CacheKeyPrefix + TokenHash.Compute(clientId),
            (this, clientId),
            static (state, ct) => state.Item1.FetchAsync(state.clientId, ct),
            new HybridCacheEntryOptions { Expiration = settings.CacheDuration, LocalCacheExpiration = settings.CacheDuration },
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (resolved.Failure is not null) {
            LogRefused(logger, clientId, resolved.Failure);
            return new(null, resolved.Failure);
        }
        return new(new OAuthClient(
            clientId,
            null,
            OAuthClient.InteractiveGrants,
            OAuthClient.DefaultScopes,
            resolved.RedirectUris!.ToFrozenSet(StringComparer.Ordinal),
            ClientSource.Metadata,
            resolved.Name,
            RequiresConsent: true), null);
    }

    private static string? Refusal(string clientId, ClientMetadataOptions settings) {
        if (!Uri.TryCreate(clientId, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps) {
            return "client_id is not an https URL";
        }
        if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.Query)) {
            return "client_id URL may not carry credentials, a query or a fragment";
        }
        if (uri.AbsolutePath.Length <= 1 || uri.Segments.Any(s => s.TrimEnd('/') is "." or "..")
            || !string.Equals(uri.AbsoluteUri, clientId, StringComparison.Ordinal)) {
            return "client_id URL must have a normalized path";
        }
        if (!uri.IsDefaultPort) {
            return "client_id URL must use the default https port";
        }
        if (!settings.IsAllowedHost(uri.IdnHost)) {
            return $"host {uri.IdnHost} is not allowed to serve client metadata";
        }
        return null;
    }

    private async ValueTask<ResolvedClientMetadata> FetchAsync(string clientId, CancellationToken cancellationToken) {
        var settings = options.Value.ClientMetadataDocuments;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(settings.FetchTimeout);
        try {
            using var http = httpClients.CreateClient(SafeHttp.ClientName);
            using var request = new HttpRequestMessage(HttpMethod.Get, clientId);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token)
                .ConfigureAwait(false);
            if (response.StatusCode != System.Net.HttpStatusCode.OK) {
                return Failed($"fetch returned {(int)response.StatusCode}");
            }
            if (response.Content.Headers.ContentLength > settings.MaxDocumentBytes) {
                return Failed("document is too large");
            }

            var buffer = new byte[settings.MaxDocumentBytes + 1];
            var stream = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
            await using (stream.ConfigureAwait(false)) {
                var read = 0;
                int n;
                while (read < buffer.Length && (n = await stream.ReadAsync(buffer.AsMemory(read), timeout.Token).ConfigureAwait(false)) > 0) {
                    read += n;
                }
                if (read > settings.MaxDocumentBytes) {
                    return Failed("document is too large");
                }
                var document = JsonSerializer.Deserialize(buffer.AsSpan(0, read), AuthJsonContext.Default.ClientMetadataDocument);
                return Validate(clientId, document);
            }
        } catch (Exception ex) when (ex is HttpRequestException or JsonException or OperationCanceledException
            && !cancellationToken.IsCancellationRequested) {
            return Failed(ex is HttpRequestException ? $"fetch failed: {ex.Message}" : $"fetch failed: {ex.GetType().Name}");
        }
    }

    private static ResolvedClientMetadata Validate(string clientId, ClientMetadataDocument? document) {
        if (document is null || !string.Equals(document.ClientId, clientId, StringComparison.Ordinal)) {
            return Failed("document client_id does not match its URL");
        }
        if (document.RedirectUris is not { Count: > 0 and <= 10 } redirects
            || redirects.Any(r => !Uri.TryCreate(r, UriKind.Absolute, out var u) || !string.IsNullOrEmpty(u.Fragment)
                || !AuthOptions.IsSecureOrLoopback(u))) {
            return Failed("document needs 1 to 10 absolute redirect_uris, https or http for localhost");
        }
        if (document.TokenEndpointAuthMethod is not (null or "none")) {
            return Failed("only token_endpoint_auth_method none is supported");
        }
        // A document lists what the client can use with any server. Grants Neti doesn't offer are never given to it.
        if (document.GrantTypes is { Count: > 0 } grants && !grants.Contains(GrantTypes.AuthorizationCode, StringComparer.Ordinal)) {
            return Failed("grant_types must include authorization_code");
        }
        var name = string.IsNullOrWhiteSpace(document.ClientName) ? null : document.ClientName.Trim()[..Math.Min(document.ClientName.Trim().Length, 100)];
        return new ResolvedClientMetadata(name, redirects, null);
    }

    private static ResolvedClientMetadata Failed(string reason) => new(null, null, reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Client metadata document {ClientId} refused: {Reason}")]
    private static partial void LogRefused(ILogger logger, string clientId, string reason);
}
