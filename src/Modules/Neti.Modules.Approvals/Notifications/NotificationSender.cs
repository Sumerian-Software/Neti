using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Approvals;

/// <summary>A failure that retrying can't fix, such as a refused sign-in, a 4xx answer or settings that need editing.</summary>
[SuppressMessage("Design", "CA1064:Exceptions should be public", Justification = "Never leaves the module.")]
internal sealed class PermanentNotificationException : InvalidOperationException {
    public PermanentNotificationException() {
    }

    public PermanentNotificationException(string message) : base(message) {
    }

    public PermanentNotificationException(string message, Exception? innerException) : base(message, innerException) {
    }
}

/// <summary>The receiver asked Neti to slow down; <see cref="RetryAfter"/> is how long it asked to wait, capped.</summary>
[SuppressMessage("Design", "CA1064:Exceptions should be public", Justification = "Never leaves the module.")]
internal sealed class ThrottledNotificationException : InvalidOperationException {
    public ThrottledNotificationException() {
    }

    public ThrottledNotificationException(string message) : base(message) {
    }

    public ThrottledNotificationException(string message, Exception? innerException) : base(message, innerException) {
    }

    public ThrottledNotificationException(string message, TimeSpan retryAfter) : base(message) {
        RetryAfter = retryAfter;
    }

    public TimeSpan? RetryAfter { get; }
}

/// <summary>Delivers approval notices through a channel. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class NotificationSender {
    internal const string HttpClientName = "approvals.notifications";
    internal const int MaxResponseBytes = 64 * 1024;
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);
    internal static readonly TimeSpan MaxRetryAfter = TimeSpan.FromSeconds(60);

    private readonly IHttpClientFactory _http;
    private readonly IServiceProvider _services;
    private readonly ISecretProtector _protector;
    private readonly TimeProvider _time;
    private readonly bool _allowPrivateSmtpHost;
    private readonly ConcurrentDictionary<Guid, GraphToken> _graphTokens = new();

    internal NotificationSender(IHttpClientFactory http, IServiceProvider services, ISecretProtector protector, TimeProvider time, bool allowPrivateSmtpHost) {
        _http = http;
        _services = services;
        _protector = protector;
        _time = time;
        _allowPrivateSmtpHost = allowPrivateSmtpHost;
    }

    private sealed record GraphToken(string Key, string Value, DateTimeOffset RefreshAt);

    /// <summary>Sends the notice. Throws InvalidOperationException with a message safe to show and store.</summary>
    internal async Task SendAsync(ChannelRecord channel, ApprovalNotice notice, CancellationToken cancellationToken) {
        Dictionary<string, string> settings;
        try {
            settings = ChannelRules.Settings(channel, _protector);
        } catch (CryptographicException ex) {
            throw new PermanentNotificationException($"The stored URL of channel {channel.Name} can't be read; enter it again.", ex);
        }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout * 2);
        try {
            var secret = Secret(channel);
            var send = channel.Kind switch {
                NotificationKind.Smtp => SmtpAsync(settings, secret, notice, timeout.Token),
                NotificationKind.Graph => GraphAsync(channel.Id, settings, secret, notice, timeout.Token),
                NotificationKind.Webhook => WebhookAsync(settings, secret, notice, timeout.Token),
                _ => TeamsAsync(settings, secret, notice, timeout.Token),
            };
            await send.ConfigureAwait(false);
        } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) {
            throw new InvalidOperationException("The channel didn't answer in time.");
        } catch (InvalidOperationException) {
            throw;
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            throw Describe(ex);
        }
    }

    private string? Secret(ChannelRecord channel) {
        try {
            return channel.Secret is null ? null : _protector.Unprotect(channel.Secret, ChannelRules.SecretContext(channel.Id));
        } catch (CryptographicException ex) {
            throw new PermanentNotificationException($"The stored secret of channel {channel.Name} can't be read; enter it again.", ex);
        }
    }

    private async Task SmtpAsync(Dictionary<string, string> s, string? password, ApprovalNotice notice, CancellationToken ct) {
        using var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(s[ChannelRules.From]));
        foreach (var to in ChannelRules.Addresses(s[ChannelRules.To])) {
            message.To.Add(MailboxAddress.Parse(to));
        }
        message.Subject = notice.Title;
        message.Body = new BodyBuilder { TextBody = notice.PlainText(), HtmlBody = await notice.HtmlAsync(_services).ConfigureAwait(false) }.ToMessageBody();

        using var smtp = new SmtpClient { Timeout = (int)Timeout.TotalMilliseconds };
        var security = s[ChannelRules.Security] switch {
            "tls" => SecureSocketOptions.SslOnConnect,
            "none" => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls,
        };
        var host = s[ChannelRules.Host];
        var port = int.Parse(s[ChannelRules.Port], CultureInfo.InvariantCulture);
        // MailKit is handed a socket to the checked address, so a second DNS answer can't redirect it.
        using var socket = await SmtpSocketAsync(host, port, ct).ConfigureAwait(false);
        await smtp.ConnectAsync(socket, host, port, security, ct).ConfigureAwait(false);
        if (s.TryGetValue(ChannelRules.Username, out var user) && password is not null) {
            await smtp.AuthenticateAsync(user, password, ct).ConfigureAwait(false);
        }
        await smtp.SendAsync(message, ct).ConfigureAwait(false);
        await smtp.DisconnectAsync(true, ct).ConfigureAwait(false);
    }

    private async Task<Socket> SmtpSocketAsync(string host, int port, CancellationToken ct) {
        IPAddress[] addresses;
        try {
            addresses = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
        } catch (SocketException ex) {
            throw new InvalidOperationException("Couldn't find the SMTP server's address.", ex);
        }
        var target = addresses.FirstOrDefault(a => _allowPrivateSmtpHost || PublicNetwork.IsPublic(a))
            ?? throw new PermanentNotificationException(addresses.Length == 0
                ? "Couldn't find the SMTP server's address."
                : "The SMTP server isn't at a public address. Set Neti:Approvals:AllowPrivateSmtpHost to send through an internal relay.");
        Socket? socket = new(target.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try {
            await socket.ConnectAsync(target, port, ct).ConfigureAwait(false);
            var connected = socket;
            socket = null;
            return connected;
        } finally {
            socket?.Dispose();
        }
    }

    // https://learn.microsoft.com/graph/api/user-sendmail
    private async Task GraphAsync(Guid channelId, Dictionary<string, string> s, string? clientSecret, ApprovalNotice notice, CancellationToken ct) {
        var http = _http.CreateClient(HttpClientName);
        var (token, cached) = await GraphTokenAsync(http, channelId, s, clientSecret ?? "", ct).ConfigureAwait(false);

        using var request = new HttpRequestMessage(HttpMethod.Post,
            new Uri($"https://graph.microsoft.com/v1.0/users/{Uri.EscapeDataString(s[ChannelRules.Sender])}/sendMail"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Content = new ByteArrayContent(GraphMessage(s, notice, await notice.HtmlAsync(_services).ConfigureAwait(false)));
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        using var sent = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!sent.IsSuccessStatusCode) {
            if (sent.StatusCode == HttpStatusCode.Unauthorized) {
                _graphTokens.TryRemove(channelId, out _);
            }
            var detail = GraphError(await ReadBoundedAsync(sent.Content, ct).ConfigureAwait(false));
            var message = sent.StatusCode switch {
                HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized =>
                    $"Graph refused to send as {s[ChannelRules.Sender]}: the app needs the Mail.Send application permission with admin consent, and access to that mailbox. {detail}",
                HttpStatusCode.NotFound => $"Graph found no mailbox {s[ChannelRules.Sender]}. {detail}",
                _ => $"Graph answered {(int)sent.StatusCode}. {detail}",
            };
            throw IsPermanent(sent.StatusCode) && !(cached && sent.StatusCode == HttpStatusCode.Unauthorized)
                ? new PermanentNotificationException(message)
                : Retryable(sent, message);
        }
    }

    private async Task<(string Token, bool Cached)> GraphTokenAsync(
        HttpClient http, Guid channelId, Dictionary<string, string> s, string clientSecret, CancellationToken ct) {
        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{s[ChannelRules.Tenant]}\n{s[ChannelRules.ClientId]}\n{clientSecret}")));
        var now = _time.GetUtcNow();
        if (_graphTokens.TryGetValue(channelId, out var known) && known.Key == key && known.RefreshAt > now) {
            return (known.Value, true);
        }
        var tenant = Uri.EscapeDataString(s[ChannelRules.Tenant]);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> {
            ["client_id"] = s[ChannelRules.ClientId],
            ["client_secret"] = clientSecret,
            ["scope"] = "https://graph.microsoft.com/.default",
            ["grant_type"] = "client_credentials",
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri($"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")) { Content = form };
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        var body = await ReadBoundedAsync(response.Content, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode || Field(body, "access_token") is not { } token) {
            _graphTokens.TryRemove(channelId, out _);
            var reason = Field(body, "error_description")?.Split('\n', 2)[0].Trim() ?? $"HTTP {(int)response.StatusCode}";
            var message = $"Microsoft sign-in for the app failed: {reason}";
            throw IsPermanent(response.StatusCode) ? new PermanentNotificationException(message) : new InvalidOperationException(message);
        }
        if (Seconds(body, "expires_in") is { } lifetime && lifetime > 120) {
            _graphTokens[channelId] = new GraphToken(key, token, now.AddSeconds(lifetime - 60));
        }
        return (token, false);
    }

    private static byte[] GraphMessage(Dictionary<string, string> s, ApprovalNotice notice, string html) {
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream)) {
            w.WriteStartObject();
            w.WriteStartObject("message");
            w.WriteString("subject", notice.Title);
            w.WriteStartObject("body");
            w.WriteString("contentType", "HTML");
            w.WriteString("content", html);
            w.WriteEndObject();
            w.WriteStartArray("toRecipients");
            foreach (var to in ChannelRules.Addresses(s[ChannelRules.To])) {
                w.WriteStartObject();
                w.WriteStartObject("emailAddress");
                w.WriteString("address", to);
                w.WriteEndObject();
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteBoolean("saveToSentItems", false);
            w.WriteEndObject();
        }
        return stream.ToArray();
    }

    // Signed like audit webhooks: sha256= hex HMAC of "{X-Neti-Timestamp}.{body}", so receivers can reject replays.
    private async Task WebhookAsync(Dictionary<string, string> s, string? secret, ApprovalNotice notice, CancellationToken ct) {
        var body = notice.WebhookJson();
        var timestamp = _time.GetUtcNow().ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(s[ChannelRules.Url]));
        request.Content = new ByteArrayContent(body);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        request.Headers.TryAddWithoutValidation("X-Neti-Timestamp", timestamp);
        if (!string.IsNullOrEmpty(secret)) {
            request.Headers.TryAddWithoutValidation("X-Neti-Signature", "sha256=" + Sign(Encoding.UTF8.GetBytes(secret), timestamp, body));
        }
        await PostAsync(request, "Webhook", ct).ConfigureAwait(false);
    }

    private async Task TeamsAsync(Dictionary<string, string> s, string? query, ApprovalNotice notice, CancellationToken ct) {
        if (query is null) {
            throw new PermanentNotificationException("The Teams workflow URL is incomplete; paste it again.");
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri($"{s[ChannelRules.Url]}?{query}"));
        request.Content = new ByteArrayContent(notice.TeamsJson());
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        await PostAsync(request, "The Teams workflow", ct).ConfigureAwait(false);
    }

    private async Task PostAsync(HttpRequestMessage request, string what, CancellationToken ct) {
        request.Headers.UserAgent.ParseAdd("Neti/1.0");
        using var response = await _http.CreateClient(HttpClientName).SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode) {
            var message = $"{what} answered HTTP {(int)response.StatusCode}.";
            throw IsPermanent(response.StatusCode) ? new PermanentNotificationException(message) : Retryable(response, message);
        }
    }

    // https://www.rfc-editor.org/rfc/rfc9110#field.retry-after
    private InvalidOperationException Retryable(HttpResponseMessage response, string message) {
        if (response.StatusCode is not (HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable) || response.Headers.RetryAfter is not { } after) {
            return new InvalidOperationException(message);
        }
        var wait = after.Delta ?? (after.Date is { } at ? at - _time.GetUtcNow() : TimeSpan.Zero);
        if (wait <= TimeSpan.Zero) {
            return new InvalidOperationException(message);
        }
        wait = wait > MaxRetryAfter ? MaxRetryAfter : wait;
        return new ThrottledNotificationException($"{message} It asked to wait {Math.Ceiling(wait.TotalSeconds):0} s before trying again.", wait);
    }

    private static bool IsPermanent(HttpStatusCode status) =>
        (int)status is >= 400 and < 500 && status is not (HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests);

    private static async Task<string> ReadBoundedAsync(HttpContent content, CancellationToken ct) {
        var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false)) {
            var buffer = new byte[MaxResponseBytes];
            var read = 0;
            int n;
            while (read < buffer.Length && (n = await stream.ReadAsync(buffer.AsMemory(read), ct).ConfigureAwait(false)) > 0) {
                read += n;
            }
            return Encoding.UTF8.GetString(buffer, 0, read);
        }
    }

    internal static string Sign(byte[] secret, string timestamp, byte[] body) {
        var signed = new byte[Encoding.UTF8.GetByteCount(timestamp) + 1 + body.Length];
        var written = Encoding.UTF8.GetBytes(timestamp, signed);
        signed[written] = (byte)'.';
        body.CopyTo(signed, written + 1);
        return Convert.ToHexStringLower(HMACSHA256.HashData(secret, signed));
    }

    private static string? Field(string json, string name) {
        try {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty(name, out var value)
                && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        } catch (JsonException) {
            return null;
        }
    }

    private static int? Seconds(string json, string name) {
        try {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty(name, out var value)
                && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var seconds) ? seconds : null;
        } catch (JsonException) {
            return null;
        }
    }

    private static string GraphError(string json) {
        try {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.TryGetProperty("error", out var error) && error.TryGetProperty("message", out var message)
                ? message.GetString() ?? "" : "";
        } catch (JsonException) {
            return "";
        }
    }

    // SMTP errors get fixed sentences: the server's own text could be anything, and Test must not become a banner scanner.
    private static InvalidOperationException Describe(Exception ex) => ex switch {
        AuthenticationException => new PermanentNotificationException("The SMTP server refused the username or password.", ex),
        SslHandshakeException => new PermanentNotificationException("Couldn't set up TLS with the SMTP server; check the port and security setting.", ex),
        SmtpCommandException { StatusCode: >= (SmtpStatusCode)500 } smtp =>
            new PermanentNotificationException($"The SMTP server refused the connection or the message ({(int)smtp.StatusCode}).", ex),
        CommandException or ProtocolException => new InvalidOperationException("The SMTP server refused the connection or the message.", ex),
        SocketException or IOException => new InvalidOperationException("Couldn't connect to the SMTP server.", ex),
        ParseException or FormatException or KeyNotFoundException =>
            new PermanentNotificationException("The channel's settings are incomplete or invalid; edit and save it again.", ex),
        HttpRequestException http => new InvalidOperationException(http.Message, ex),
        _ => new InvalidOperationException(ex.Message, ex),
    };
}
