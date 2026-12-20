using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Neti.Abstractions.Web;

namespace Neti.Modules.Audit;

/// <summary>
/// POSTs batches as <c>{"source":"neti","delivery":id,"events":[...]}</c>. With a secret, X-Neti-Signature carries
/// <c>sha256=</c> and the hex HMAC-SHA256 of <c>{X-Neti-Timestamp}.{body}</c>, so a receiver can check the sender and
/// reject replays. A batch counts as delivered only on a 2xx answer; redirects are not followed.
/// </summary>
internal sealed class WebhookExporter : IAuditExporter {
    private readonly HttpClient _http;
    private readonly Uri _url;
    private readonly byte[]? _secret;
    private readonly IReadOnlyDictionary<string, string> _headers;
    private readonly TimeProvider _time;

    public WebhookExporter(Uri url, string? secret, IReadOnlyDictionary<string, string> headers, TimeProvider time, bool publicOnly) {
        _url = url;
        _secret = string.IsNullOrEmpty(secret) ? null : Encoding.UTF8.GetBytes(secret);
        _headers = headers;
        _time = time;
#pragma warning disable CA2000 // The HttpClient owns the handler and disposes it.
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) };
#pragma warning restore CA2000
        if (publicOnly) {
            handler.UseProxy = false;
            handler.ConnectCallback = PublicNetwork.ConnectPublicOnlyAsync;
        }
        _http = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        Destination = url.GetLeftPart(UriPartial.Path);
    }

    public string Destination { get; }

    public async Task<string?> SendAsync(IReadOnlyList<ExportedAuditEvent> batch, CancellationToken cancellationToken) {
        var delivery = Guid.CreateVersion7().ToString("N");
        var body = Encode(delivery, batch);
        var timestamp = _time.GetUtcNow().ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        using var request = new HttpRequestMessage(HttpMethod.Post, _url);
        request.Content = new ByteArrayContent(body);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        request.Headers.UserAgent.ParseAdd("Neti/1.0");
        request.Headers.TryAddWithoutValidation("X-Neti-Delivery", delivery);
        request.Headers.TryAddWithoutValidation("X-Neti-Timestamp", timestamp);
        if (_secret is not null) {
            request.Headers.TryAddWithoutValidation("X-Neti-Signature", "sha256=" + Sign(_secret, timestamp, body));
        }
        foreach (var (name, value) in _headers) {
            request.Headers.TryAddWithoutValidation(name, value);
        }

        using var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode) {
            var answer = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            throw new HttpRequestException(
                $"Webhook answered {(int)response.StatusCode}: {answer[..Math.Min(answer.Length, 200)]}", null, response.StatusCode);
        }
        return null;
    }

    public ValueTask DisposeAsync() {
        _http.Dispose();
        return ValueTask.CompletedTask;
    }

    internal static string Sign(byte[] secret, string timestamp, byte[] body) {
        var signed = new byte[Encoding.UTF8.GetByteCount(timestamp) + 1 + body.Length];
        var written = Encoding.UTF8.GetBytes(timestamp, signed);
        signed[written] = (byte)'.';
        body.CopyTo(signed, written + 1);
        return Convert.ToHexStringLower(HMACSHA256.HashData(secret, signed));
    }

    private static byte[] Encode(string delivery, IReadOnlyList<ExportedAuditEvent> batch) {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream)) {
            writer.WriteStartObject();
            writer.WriteString("source", "neti");
            writer.WriteString("delivery", delivery);
            writer.WriteStartArray("events");
            foreach (var e in batch) {
                JsonSerializer.Serialize(writer, e, AuditExportJsonContext.Default.ExportedAuditEvent);
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        return stream.ToArray();
    }
}
