using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using Neti.Abstractions.Security;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Approvals;

/// <summary>Delivers approval notices through a channel. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class NotificationSender {
    internal const string HttpClientName = "approvals.notifications";
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private readonly IHttpClientFactory _http;
    private readonly ISecretProtector _protector;
    private readonly TimeProvider _time;

    internal NotificationSender(IHttpClientFactory http, ISecretProtector protector, TimeProvider time) {
        _http = http;
        _protector = protector;
        _time = time;
    }

    /// <summary>Sends the notice. Throws InvalidOperationException with a message safe to show and store.</summary>
    internal async Task SendAsync(ChannelRecord channel, ApprovalNotice notice, CancellationToken cancellationToken) {
        var settings = ChannelRules.Settings(channel);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout * 2);
        try {
            var secret = Secret(channel);
            var send = channel.Kind switch {
                NotificationKind.Smtp => SmtpAsync(settings, secret, notice, timeout.Token),
                NotificationKind.Graph => GraphAsync(settings, secret, notice, timeout.Token),
                NotificationKind.Webhook => WebhookAsync(settings, secret, notice, timeout.Token),
                _ => TeamsAsync(settings, secret, notice, timeout.Token),
            };
            await send.ConfigureAwait(false);
        } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) {
            throw new InvalidOperationException("The channel didn't answer in time.");
        } catch (InvalidOperationException) {
            throw;
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            throw new InvalidOperationException(Describe(ex), ex);
        }
    }

    private string? Secret(ChannelRecord channel) {
        try {
            return channel.Secret is null ? null : _protector.Unprotect(channel.Secret, ChannelRules.SecretContext(channel.Id));
        } catch (CryptographicException ex) {
            throw new InvalidOperationException($"The stored secret of channel {channel.Name} can't be read; enter it again.", ex);
        }
    }

    private static async Task SmtpAsync(Dictionary<string, string> s, string? password, ApprovalNotice notice, CancellationToken ct) {
        using var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(s[ChannelRules.From]));
        foreach (var to in ChannelRules.Addresses(s[ChannelRules.To])) {
            message.To.Add(MailboxAddress.Parse(to));
        }
        message.Subject = notice.Title;
        message.Body = new BodyBuilder { TextBody = notice.PlainText(), HtmlBody = notice.Html() }.ToMessageBody();

        using var smtp = new SmtpClient { Timeout = (int)Timeout.TotalMilliseconds };
        var security = s[ChannelRules.Security] switch {
            "tls" => SecureSocketOptions.SslOnConnect,
            "none" => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls,
        };
        await smtp.ConnectAsync(s[ChannelRules.Host], int.Parse(s[ChannelRules.Port], CultureInfo.InvariantCulture), security, ct).ConfigureAwait(false);
        if (s.TryGetValue(ChannelRules.Username, out var user) && password is not null) {
            await smtp.AuthenticateAsync(user, password, ct).ConfigureAwait(false);
        }
        await smtp.SendAsync(message, ct).ConfigureAwait(false);
        await smtp.DisconnectAsync(true, ct).ConfigureAwait(false);
    }

    // https://learn.microsoft.com/graph/api/user-sendmail
    private async Task GraphAsync(Dictionary<string, string> s, string? clientSecret, ApprovalNotice notice, CancellationToken ct) {
        var http = _http.CreateClient(HttpClientName);
        var tenant = Uri.EscapeDataString(s[ChannelRules.Tenant]);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> {
            ["client_id"] = s[ChannelRules.ClientId],
            ["client_secret"] = clientSecret ?? "",
            ["scope"] = "https://graph.microsoft.com/.default",
            ["grant_type"] = "client_credentials",
        });
        string token;
        using (var response = await http.PostAsync(new Uri($"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"), form, ct).ConfigureAwait(false)) {
            var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode || Field(body, "access_token") is not { } accessToken) {
                var reason = Field(body, "error_description")?.Split('\n', 2)[0].Trim() ?? $"HTTP {(int)response.StatusCode}";
                throw new InvalidOperationException($"Microsoft sign-in for the app failed: {reason}");
            }
            token = accessToken;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post,
            new Uri($"https://graph.microsoft.com/v1.0/users/{Uri.EscapeDataString(s[ChannelRules.Sender])}/sendMail"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Content = new ByteArrayContent(GraphMessage(s, notice));
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        using var sent = await http.SendAsync(request, ct).ConfigureAwait(false);
        if (!sent.IsSuccessStatusCode) {
            var body = await sent.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var detail = GraphError(body);
            throw new InvalidOperationException(sent.StatusCode switch {
                HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized =>
                    $"Graph refused to send as {s[ChannelRules.Sender]}: the app needs the Mail.Send application permission with admin consent, and access to that mailbox. {detail}",
                HttpStatusCode.NotFound => $"Graph found no mailbox {s[ChannelRules.Sender]}. {detail}",
                _ => $"Graph answered {(int)sent.StatusCode}. {detail}",
            });
        }
    }

    private static byte[] GraphMessage(Dictionary<string, string> s, ApprovalNotice notice) {
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream)) {
            w.WriteStartObject();
            w.WriteStartObject("message");
            w.WriteString("subject", notice.Title);
            w.WriteStartObject("body");
            w.WriteString("contentType", "HTML");
            w.WriteString("content", notice.Html());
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
            throw new InvalidOperationException("The Teams workflow URL is incomplete; paste it again.");
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri($"{s[ChannelRules.Url]}?{query}"));
        request.Content = new ByteArrayContent(notice.TeamsJson());
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        await PostAsync(request, "The Teams workflow", ct).ConfigureAwait(false);
    }

    private async Task PostAsync(HttpRequestMessage request, string what, CancellationToken ct) {
        request.Headers.UserAgent.ParseAdd("Neti/1.0");
        using var response = await _http.CreateClient(HttpClientName).SendAsync(request, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode) {
            var answer = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new InvalidOperationException($"{what} answered {(int)response.StatusCode}: {answer[..Math.Min(answer.Length, 200)]}");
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

    private static string GraphError(string json) {
        try {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.TryGetProperty("error", out var error) && error.TryGetProperty("message", out var message)
                ? message.GetString() ?? "" : "";
        } catch (JsonException) {
            return "";
        }
    }

    private static string Describe(Exception ex) => ex switch {
        AuthenticationException => "The SMTP server refused the username or password.",
        SslHandshakeException => "Couldn't set up TLS with the SMTP server; check the port and security setting.",
        SmtpCommandException smtp => $"The SMTP server refused the message ({(int)smtp.StatusCode}): {smtp.Message}",
        HttpRequestException http => http.Message,
        _ => ex.Message,
    };
}
