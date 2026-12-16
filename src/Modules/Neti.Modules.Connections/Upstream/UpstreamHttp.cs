using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace Neti.Modules.Connections;

/// <summary>A backend's authorization server refused or could not be used; the message is safe to show to people.</summary>
[SuppressMessage("Design", "CA1032:Implement standard exception constructors", Justification = "Internal; always built with a message.")]
[SuppressMessage("Design", "CA1064:Exceptions should be public", Justification = "Never leaves the module.")]
internal sealed class UpstreamException(string message) : Exception(message);

/// <summary>
/// Calls to backends and their authorization servers: no redirects, bounded responses, https unless loopback.
/// <see cref="Client"/> reaches only public addresses unless private authorization servers are allowed;
/// <see cref="BackendClient"/> is for the backend's own origin, which an administrator chose.
/// </summary>
internal sealed class UpstreamHttp(IHttpClientFactory clients, IOptions<ConnectionsOptions> options) {
    public const string ClientName = "neti.connections";
    public const string BackendClientName = "neti.connections.backend";

    public HttpClient Client => clients.CreateClient(ClientName);

    public HttpClient BackendClient => clients.CreateClient(BackendClientName);

    public int MaxResponseBytes => options.Value.MaxResponseBytes;

    public static bool IsAllowedEndpoint(Uri? uri) =>
        uri is { IsAbsoluteUri: true } && string.IsNullOrEmpty(uri.Fragment)
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback));

    public static Uri? Endpoint(JsonElement document, string property) =>
        document.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
        && Uri.TryCreate(value.GetString(), UriKind.Absolute, out var uri) && IsAllowedEndpoint(uri)
            ? uri
            : null;

    public static Uri RequiredEndpoint(JsonElement document, string property) =>
        Endpoint(document, property)
        ?? throw new UpstreamException($"The authorization server's metadata has no usable {property} (https, or http on loopback).");

    /// <summary>The JSON document at the URL, or null when it is not there (404, 405 or not JSON).</summary>
    public async Task<JsonElement?> TryGetJsonAsync(Uri url, CancellationToken cancellationToken, bool backend = false) {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var response = await (backend ? BackendClient : Client).SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed or HttpStatusCode.Unauthorized
            || !response.IsSuccessStatusCode) {
            return null;
        }
        return await ReadJsonAsync(response, cancellationToken).ConfigureAwait(false);
    }

    public async Task<JsonElement?> ReadJsonAsync(HttpResponseMessage response, CancellationToken cancellationToken) {
        if (response.Content.Headers.ContentLength > MaxResponseBytes) {
            return null;
        }
        var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false)) {
            using var buffer = new MemoryStream();
            var chunk = new byte[16 * 1024];
            int read;
            while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0) {
                if (buffer.Length + read > MaxResponseBytes) {
                    return null;
                }
                await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }
            try {
                using var document = JsonDocument.Parse(buffer.ToArray());
                return document.RootElement.ValueKind == JsonValueKind.Object ? document.RootElement.Clone() : null;
            } catch (JsonException) {
                return null;
            }
        }
    }

    public static string? String(JsonElement document, string property) =>
        document.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    public static IReadOnlyList<string> Strings(JsonElement document, string property) =>
        document.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.Array
            ? [.. value.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!)]
            : [];
}
