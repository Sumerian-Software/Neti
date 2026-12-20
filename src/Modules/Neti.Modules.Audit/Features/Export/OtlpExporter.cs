using System.Globalization;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Neti.Abstractions.Web;

namespace Neti.Modules.Audit;

/// <summary>
/// OpenTelemetry logs over OTLP/HTTP with JSON encoding. One log record per audit event: the JSON event is the body,
/// the key fields are attributes. A batch counts as delivered only on a 2xx answer.
/// </summary>
internal sealed class OtlpExporter : IAuditExporter {
    private static readonly string ServiceVersion =
        typeof(OtlpExporter).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";

    private static readonly string InstanceId = Guid.NewGuid().ToString("N");

    private readonly HttpClient _http;
    private readonly Uri _logsUri;
    private readonly IReadOnlyDictionary<string, string> _headers;
    private readonly bool _compress;
    private readonly X509Certificate2? _clientCertificate;

    public OtlpExporter(OtlpExportOptions options, bool publicOnly) {
        _logsUri = OtlpEndpoint.Resolve(options) ?? throw new InvalidOperationException("No OTLP endpoint is configured.");
        _headers = OtlpEndpoint.Headers(options);
        _compress = options.Compression;

#pragma warning disable CA2000 // The HttpClient owns the handler and disposes it.
        var handler = new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) };
#pragma warning restore CA2000
        if (publicOnly) {
            handler.UseProxy = false;
            handler.ConnectCallback = PublicNetwork.ConnectPublicOnlyAsync;
        }
        if (!string.IsNullOrEmpty(options.CaCertificatePath)) {
            var roots = new X509Certificate2Collection();
            roots.ImportFromPemFile(options.CaCertificatePath);
            var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
            policy.CustomTrustStore.AddRange(roots);
            handler.SslOptions.CertificateChainPolicy = policy;
        }
        if (!string.IsNullOrEmpty(options.ClientCertificatePath)) {
            _clientCertificate = X509Certificate2.CreateFromPemFile(options.ClientCertificatePath, options.ClientKeyPath);
            handler.SslOptions.ClientCertificates = [_clientCertificate];
        }
        _http = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        Destination = _logsUri.GetLeftPart(UriPartial.Path);
    }

    public string Destination { get; }

    public async Task<string?> SendAsync(IReadOnlyList<ExportedAuditEvent> batch, CancellationToken cancellationToken) {
        var body = Encode(batch);
        using var request = new HttpRequestMessage(HttpMethod.Post, _logsUri);
        var content = new ByteArrayContent(_compress ? Gzip(body) : body);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        if (_compress) {
            content.Headers.ContentEncoding.Add("gzip");
        }
        request.Content = content;
        foreach (var (name, value) in _headers) {
            request.Headers.TryAddWithoutValidation(name, value);
        }

        using var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var answer = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode) {
            throw new HttpRequestException(
                $"OTLP endpoint answered {(int)response.StatusCode}: {answer[..Math.Min(answer.Length, 200)]}", null, response.StatusCode);
        }
        return PartialRejection(answer);
    }

    public ValueTask DisposeAsync() {
        _http.Dispose();
        _clientCertificate?.Dispose();
        return ValueTask.CompletedTask;
    }

    /// <summary>Records the receiver accepted but will never take; resending would not change that.</summary>
    private static string? PartialRejection(string answer) {
        if (string.IsNullOrWhiteSpace(answer)) {
            return null;
        }
        try {
            using var document = JsonDocument.Parse(answer);
            if (document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("partialSuccess", out var partial)
                && partial.TryGetProperty("rejectedLogRecords", out var rejected)
                && (rejected.ValueKind == JsonValueKind.Number ? rejected.GetInt64() : long.Parse(rejected.GetString()!, CultureInfo.InvariantCulture)) > 0) {
                var message = partial.TryGetProperty("errorMessage", out var m) ? m.GetString() : null;
                return $"OTLP endpoint rejected {rejected} log records: {message}";
            }
        } catch (JsonException) {
            return null;
        }
        return null;
    }

    private static byte[] Encode(IReadOnlyList<ExportedAuditEvent> batch) {
        using var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer)) {
            w.WriteStartObject();
            w.WriteStartArray("resourceLogs");
            w.WriteStartObject();
            w.WriteStartObject("resource");
            w.WriteStartArray("attributes");
            Attribute(w, "service.name", "neti");
            Attribute(w, "service.version", ServiceVersion);
            Attribute(w, "service.instance.id", InstanceId);
            Attribute(w, "host.name", Environment.MachineName);
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteStartArray("scopeLogs");
            w.WriteStartObject();
            w.WriteStartObject("scope");
            w.WriteString("name", "neti.audit");
            w.WriteString("version", ServiceVersion);
            w.WriteEndObject();
            w.WriteStartArray("logRecords");
            foreach (var e in batch) {
                Record(w, e);
            }
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return buffer.ToArray();
    }

    private static void Record(Utf8JsonWriter w, ExportedAuditEvent e) {
        var (severity, text) = e.Outcome switch {
            "Success" => (9, "INFO"),
            "Denied" => (13, "WARN"),
            _ => (17, "ERROR"),
        };
        var nanos = ((e.Time.UtcTicks - DateTime.UnixEpoch.Ticks) * 100).ToString(CultureInfo.InvariantCulture);
        w.WriteStartObject();
        w.WriteString("timeUnixNano", nanos);
        w.WriteString("observedTimeUnixNano", nanos);
        w.WriteNumber("severityNumber", severity);
        w.WriteString("severityText", text);
        w.WriteStartObject("body");
        w.WriteString("stringValue", JsonSerializer.Serialize(e, AuditExportJsonContext.Default.ExportedAuditEvent));
        w.WriteEndObject();
        w.WriteStartArray("attributes");
        Attribute(w, "event.name", ExportedAuditEvent.Type);
        IntAttribute(w, "neti.audit.id", e.Id);
        Attribute(w, "neti.audit.action", e.Action);
        Attribute(w, "neti.audit.outcome", e.Outcome);
        Attribute(w, "user.id", e.Actor);
        Attribute(w, "user.name", e.ActorName);
        Attribute(w, "neti.audit.client_id", e.ClientId);
        Attribute(w, "client.address", e.ClientIp);
        Attribute(w, "neti.audit.target", e.Target);
        Attribute(w, "neti.audit.reason", e.Reason);
        if (e.DurationMs is { } duration) {
            w.WriteStartObject();
            w.WriteString("key", "neti.audit.duration_ms");
            w.WriteStartObject("value");
            w.WriteNumber("doubleValue", duration);
            w.WriteEndObject();
            w.WriteEndObject();
        }
        w.WriteEndArray();
        if (e.TraceId is { Length: 32 } traceId && traceId.All(char.IsAsciiHexDigit) && traceId.Any(c => c != '0')) {
            w.WriteString("traceId", traceId.ToLowerInvariant());
        }
        w.WriteEndObject();
    }

    private static void Attribute(Utf8JsonWriter w, string key, string? value) {
        if (value is null) {
            return;
        }
        w.WriteStartObject();
        w.WriteString("key", key);
        w.WriteStartObject("value");
        w.WriteString("stringValue", value);
        w.WriteEndObject();
        w.WriteEndObject();
    }

    private static void IntAttribute(Utf8JsonWriter w, string key, long value) {
        w.WriteStartObject();
        w.WriteString("key", key);
        w.WriteStartObject("value");
        w.WriteString("intValue", value.ToString(CultureInfo.InvariantCulture));
        w.WriteEndObject();
        w.WriteEndObject();
    }

    private static byte[] Gzip(byte[] body) {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest)) {
            gzip.Write(body);
        }
        return output.ToArray();
    }
}

/// <summary>Where OTLP logs go, honoring the standard OTEL_EXPORTER_OTLP_* environment variables.</summary>
internal static class OtlpEndpoint {
    public static Uri? Resolve(OtlpExportOptions options) {
        if (!string.IsNullOrWhiteSpace(options.Endpoint)) {
            return Logs(options.Endpoint);
        }
        if (!options.UseEnvironment) {
            return null;
        }
        if (Environment.GetEnvironmentVariable("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") is { Length: > 0 } logs) {
            return Uri.TryCreate(logs, UriKind.Absolute, out var full) ? full : null;
        }
        return Environment.GetEnvironmentVariable("OTEL_EXPORTER_OTLP_ENDPOINT") is { Length: > 0 } baseUrl ? Logs(baseUrl) : null;
    }

    public static IReadOnlyDictionary<string, string> Headers(OtlpExportOptions options) {
        if (options.Headers.Count > 0 || !options.UseEnvironment) {
            return new Dictionary<string, string>(options.Headers, StringComparer.OrdinalIgnoreCase);
        }
        var raw = Environment.GetEnvironmentVariable("OTEL_EXPORTER_OTLP_LOGS_HEADERS")
            ?? Environment.GetEnvironmentVariable("OTEL_EXPORTER_OTLP_HEADERS");
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in (raw ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) {
            var equals = pair.IndexOf('=', StringComparison.Ordinal);
            if (equals > 0) {
                headers[Uri.UnescapeDataString(pair[..equals].Trim())] = Uri.UnescapeDataString(pair[(equals + 1)..].Trim());
            }
        }
        return headers;
    }

    private static Uri? Logs(string baseUrl) =>
        Uri.TryCreate(baseUrl.TrimEnd('/') + "/v1/logs", UriKind.Absolute, out var uri) ? uri : null;
}
