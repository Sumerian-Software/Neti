using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

/// <summary>What every destination command shares: validation, secret storage, and building the sender.</summary>
internal static class DestinationRules {
    private const int MaxHeaders = 10;
    private const int MaxActions = 20;

    private static readonly string[] ReservedHeaders = [
        "host", "content-type", "content-length", "content-encoding", "transfer-encoding", "connection", "user-agent",
        "x-neti-delivery", "x-neti-timestamp", "x-neti-signature",
    ];

    /// <summary>
    /// The checkpoint name: stable across renames, so renaming never resends the trail. The colon keeps it apart from
    /// configured exporter names, and it fits the checkpoint's 32 characters.
    /// </summary>
    public static string ExporterName(Guid id) => "ui:" + Convert.ToBase64String(id.ToByteArray(bigEndian: true)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string SecretContext(Guid id) => $"audit.destination.secret:{id:N}";

    private static string HeadersContext(Guid id) => $"audit.destination.headers:{id:N}";

    public static string? Invalid(AuditDestinationSettings s, ISecretProtector protector) {
        if (string.IsNullOrWhiteSpace(s.Name) || s.Name.Trim().Length > 60) {
            return "Give the destination a name of up to 60 characters.";
        }
        if (!Enum.IsDefined(s.Type)) {
            return "Unknown destination type.";
        }
        if (s.Url is not { IsAbsoluteUri: true } url || (url.Scheme != Uri.UriSchemeHttps && url.Scheme != Uri.UriSchemeHttp)
            || !string.IsNullOrEmpty(url.UserInfo) || !string.IsNullOrEmpty(url.Fragment) || url.OriginalString.Length > 2048) {
            return "The URL must be an http or https address without credentials or a fragment.";
        }
        if (s.Headers is { } headers) {
            if (headers.Count > MaxHeaders) {
                return $"Use at most {MaxHeaders} headers.";
            }
            if (headers.Keys.FirstOrDefault(n => !IsHeaderName(n) || ReservedHeaders.Contains(n.ToLowerInvariant())) is { } bad) {
                return $"The header \"{bad}\" isn't allowed: use letters, digits and dashes, and not one Neti sets itself.";
            }
            if (headers.Values.Any(v => v.Length is 0 or > 4096 || v.Any(c => c < ' ' || c == '\u007f'))) {
                return "Header values must be 1-4096 printable characters on one line.";
            }
        }
        if (s.Secret is { Length: > 0 } secret && (s.Type != AuditDestinationType.Webhook || secret.Length is < 16 or > 256)) {
            return s.Type != AuditDestinationType.Webhook
                ? "Only webhooks are signed; put an OTLP token in a header instead."
                : "The signing secret must be 16-256 characters.";
        }
        if (((s.Secret is { Length: > 0 }) || s.Headers is { Count: > 0 }) && !protector.IsAvailable) {
            return "Storing secrets needs Neti:Secrets:Keys to be configured.";
        }
        if (s.Actions.Count > MaxActions || s.Actions.Any(a => a.Length is 0 or > 64 || !a.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))) {
            return $"Use at most {MaxActions} action prefixes of letters, digits, dots, dashes and underscores, e.g. promptsecurity.";
        }
        return null;
    }

    /// <summary>Refuses a destination that resolves only to loopback or private addresses, unless those are allowed.</summary>
    public static async Task<string?> PrivateTargetAsync(Uri url, bool publicOnly, CancellationToken cancellationToken) {
        if (!publicOnly) {
            return null;
        }
        IPAddress[] addresses;
        try {
            addresses = IPAddress.TryParse(url.IdnHost, out var literal)
                ? [literal]
                : await Dns.GetHostAddressesAsync(url.IdnHost, cancellationToken).ConfigureAwait(false);
        } catch (SocketException) {
            return $"{url.Host} can't be found. Check the address.";
        }
        return addresses.Any(PublicNetwork.IsPublic)
            ? null
            : "The destination isn't at a public address. Set Neti:Audit:AllowPrivateDestinations to send to an internal collector.";
    }

    public static void Apply(AuditDestinationRecord record, AuditDestinationSettings s, ISecretProtector protector) {
        record.Name = s.Name.Trim();
        record.Type = s.Type;
        record.Url = s.Url.OriginalString;
        record.Enabled = s.Enabled;
        record.Actions = [.. s.Actions.Select(a => a.Trim()).Where(a => a.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)];
        if (s.Type != AuditDestinationType.Webhook) {
            record.Secret = null;
        } else if (s.Secret is not null) {
            record.Secret = s.Secret.Length == 0 ? null : protector.Protect(s.Secret, SecretContext(record.Id));
        }
        if (s.Headers is not null) {
            record.Headers = s.Headers.Count == 0
                ? null
                : protector.Protect(JsonSerializer.Serialize(s.Headers, DestinationJsonContext.Default.DictionaryStringString), HeadersContext(record.Id));
            record.HeaderNames = [.. s.Headers.Keys.Order(StringComparer.OrdinalIgnoreCase)];
        }
    }

    /// <summary>The sender for a destination. Throws InvalidOperationException when its secrets can't be read.</summary>
    public static IAuditExporter CreateExporter(AuditDestinationRecord record, ISecretProtector protector, TimeProvider time, bool publicOnly) {
        Dictionary<string, string> headers;
        string? secret;
        try {
            headers = record.Headers is null
                ? []
                : JsonSerializer.Deserialize(protector.Unprotect(record.Headers, HeadersContext(record.Id)), DestinationJsonContext.Default.DictionaryStringString) ?? [];
            secret = record.Secret is null ? null : protector.Unprotect(record.Secret, SecretContext(record.Id));
        } catch (CryptographicException ex) {
            throw new InvalidOperationException($"The stored secrets of destination {record.Name} can't be read; enter them again.", ex);
        }
        IAuditExporter exporter = record.Type == AuditDestinationType.Webhook
            ? new WebhookExporter(new Uri(record.Url), secret, headers, time, publicOnly)
            : new OtlpExporter(Otlp(record.Url, headers), publicOnly);
        return record.Actions.Count == 0 ? exporter : new FilteringExporter(exporter, record.Actions);
    }

    public static AuditDestinationInfo ToInfo(AuditDestinationRecord r) =>
        new(r.Id, r.Name, r.Type, new Uri(r.Url), r.Enabled, r.Secret is not null, r.HeaderNames, r.Actions, r.UpdatedAt, r.UpdatedBy);

    private static OtlpExportOptions Otlp(string url, Dictionary<string, string> headers) {
        var options = new OtlpExportOptions { Endpoint = url, Compression = true, UseEnvironment = false };
        foreach (var (name, value) in headers) {
            options.Headers[name] = value;
        }
        return options;
    }

    private static bool IsHeaderName(string name) =>
        name is { Length: > 0 and <= 64 } && name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-');
}

[System.Text.Json.Serialization.JsonSerializable(typeof(Dictionary<string, string>))]
internal sealed partial class DestinationJsonContext : System.Text.Json.Serialization.JsonSerializerContext;
