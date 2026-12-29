using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Neti.Modules.Approvals.Contracts;
using Neti.Modules.Approvals.Notifications;
using Neti.Web;

namespace Neti.Modules.Approvals;

/// <summary>What approvers are told about one request, rendered for each kind of channel.</summary>
internal sealed record ApprovalNotice(
    Guid Id, DateTimeOffset RequestedAt, DateTimeOffset ExpiresAt, string? Subject, string? PersonName, string? ClientName, string Server, string Tool,
    RiskLevel Risk, IReadOnlyList<string> Reasons, string ArgumentsJson, Uri ReviewUrl, bool IsTest, string? Tenant = null, Uri? ApproveUrl = null,
    Uri? DenyUrl = null, string? RequesterReason = null, string? Operation = null) {
    private const int ShownArguments = 2000;

    private static readonly JsonWriterOptions Pretty = new() { Indented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public static ApprovalNotice From(ApprovalRecord r, ApprovalLinks links) => new(
        r.Id, r.RequestedAt, r.ExpiresAt, r.Subject, r.PersonName, r.ClientName, r.Server, r.Tool, r.Risk, r.Reasons, r.ArgumentsJson,
        links.Review(r.Id), IsTest: false, r.Client, links.Decide(r.Id, approve: true), links.Decide(r.Id, approve: false),
        r.RequesterReason, r.Operation);

    public static ApprovalNotice Test(ApprovalActor actor, ApprovalLinks links, DateTimeOffset now) => new(
        Guid.Empty, now, now.AddHours(1), actor.Subject, actor.Name, "Neti test", "example", "delete_users", RiskLevel.High,
        ["Test notification sent from the admin UI; no call is waiting."], """{"users":["alice@example.com","bob@example.com"]}""",
        new Uri(links.Review(Guid.Empty), "."), IsTest: true);

    public string QualifiedTool => $"{Server}__{ToolLabels.Label(Tool, Inert(Operation))}";

    public string Person => Inert(PersonName) is { Length: > 0 } name
        ? Inert(Subject) is { Length: > 0 } subject && subject != name ? $"{name} ({subject})" : name
        : Inert(Subject) ?? "an unknown person";

    public string Title => (IsTest ? "[Test] " : "") + $"Approval needed: {QualifiedTool} for {Inert(PersonName) ?? Inert(Subject) ?? "unknown"}"
        + (Inert(Tenant) is { Length: > 0 } t ? $" · {t}" : "");

    public string Summary => $"{Person} wants to run {QualifiedTool}" + (Inert(Tenant) is { Length: > 0 } t ? $" on {t}" : "")
        + (Inert(ClientName) is { Length: > 0 } c ? $", using {c}." : ".");

    public IReadOnlyList<(string Label, string Value)> Facts => [
        .. Inert(Tenant) is { Length: > 0 } tenant ? [("Client", tenant)] : Array.Empty<(string, string)>(),
        ("Risk", Risk.Label()),
        ("Why", Reasons.Count == 0 ? "-" : string.Join("; ", Reasons)),
        .. Inert(RequesterReason) is { Length: > 0 } said ? [("Their reason (written by the requester)", said)] : Array.Empty<(string, string)>(),
        ("Requested", Time(RequestedAt)),
        ("Expires", Time(ExpiresAt)),
    ];

    public string ShortArguments {
        get {
            var pretty = PrettyArguments();
            return pretty.Length <= ShownArguments ? pretty : pretty[..ShownArguments] + "\n... (truncated; see Neti for the full arguments)";
        }
    }

    public string PlainText() {
        var text = new StringBuilder();
        if (IsTest) {
            text.AppendLine("This is a test notification from Neti. No call is waiting for approval.").AppendLine();
        }
        // Neti's links come before anything the requester wrote, so their text can't pose as one.
        if (ApproveUrl is not null && DenyUrl is not null) {
            text.Append("Approve: ").AppendLine(ApproveUrl.ToString());
            text.Append("Deny: ").AppendLine(DenyUrl.ToString());
            text.AppendLine("Each opens Neti, which checks it's you and asks you to confirm.");
        }
        text.Append("Review: ").AppendLine(ReviewUrl.ToString()).AppendLine();
        text.AppendLine(Summary).AppendLine();
        foreach (var (label, value) in Facts) {
            text.Append(label).Append(": ").AppendLine(value);
        }
        text.AppendLine().AppendLine("Arguments:").AppendLine(ShortArguments);
        return text.ToString();
    }

    public Task<string> HtmlAsync(IServiceProvider services) => ComponentHtml.RenderAsync<ApprovalEmail>(services, new Dictionary<string, object?> {
        [nameof(ApprovalEmail.IsTest)] = IsTest,
        [nameof(ApprovalEmail.ApproveUrl)] = ApproveUrl is not null && DenyUrl is not null ? ApproveUrl.ToString() : null,
        [nameof(ApprovalEmail.DenyUrl)] = ApproveUrl is not null && DenyUrl is not null ? DenyUrl.ToString() : null,
        [nameof(ApprovalEmail.ReviewUrl)] = ReviewUrl.ToString(),
        [nameof(ApprovalEmail.Summary)] = Summary,
        [nameof(ApprovalEmail.Facts)] = Facts,
        [nameof(ApprovalEmail.Arguments)] = ShortArguments,
    });

    public byte[] WebhookJson() {
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream)) {
            w.WriteStartObject();
            w.WriteString("type", IsTest ? "approval.test" : "approval.requested");
            w.WriteString("id", Id);
            w.WriteString("requestedAt", RequestedAt);
            w.WriteString("expiresAt", ExpiresAt);
            w.WriteStartObject("person");
            w.WriteString("subject", Inert(Subject));
            w.WriteString("name", Inert(PersonName));
            w.WriteEndObject();
            w.WriteString("client", Inert(Tenant));
            w.WriteString("app", Inert(ClientName));
            w.WriteString("server", Server);
            w.WriteString("tool", Tool);
            w.WriteString("operation", Inert(Operation) is { Length: > 0 } operation ? operation : null);
            w.WriteString("risk", Risk.Label());
            w.WriteStartArray("reasons");
            foreach (var reason in Reasons) {
                w.WriteStringValue(reason);
            }
            w.WriteEndArray();
            w.WriteString("requesterReason", Inert(RequesterReason));
            w.WritePropertyName("arguments");
            WriteArguments(w);
            w.WriteString("reviewUrl", ReviewUrl.ToString());
            if (ApproveUrl is not null && DenyUrl is not null) {
                w.WriteString("approveUrl", ApproveUrl.ToString());
                w.WriteString("denyUrl", DenyUrl.ToString());
            }
            w.WriteEndObject();
        }
        return stream.ToArray();
    }

    public byte[] TeamsJson() {
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream)) {
            w.WriteStartObject();
            w.WriteString("type", "message");
            w.WriteStartArray("attachments");
            w.WriteStartObject();
            w.WriteString("contentType", "application/vnd.microsoft.card.adaptive");
            w.WriteNull("contentUrl");
            w.WriteStartObject("content");
            w.WriteString("$schema", "http://adaptivecards.io/schemas/adaptive-card.json");
            w.WriteString("type", "AdaptiveCard");
            w.WriteString("version", "1.4");
            w.WriteStartArray("body");
            w.WriteStartObject();
            w.WriteString("type", "TextBlock");
            w.WriteString("size", "Medium");
            w.WriteString("weight", "Bolder");
            w.WriteString("text", IsTest ? "Test notification: approval needed" : "Approval needed");
            w.WriteBoolean("wrap", true);
            w.WriteEndObject();
            // TextRuns don't render markdown, so values from requesters and MCP servers can't add links to the card.
            Runs(w, [(null, IsTest ? "This is a test from Neti. No call is waiting." : null), (null, Summary)]);
            Runs(w, [.. Facts.Select(f => ((string?)f.Label, (string?)f.Value))]);
            Runs(w, [("Arguments", null)]);
            Runs(w, [(null, ShortArguments)], monospace: true);
            w.WriteEndArray();
            w.WriteStartArray("actions");
            if (ApproveUrl is not null && DenyUrl is not null) {
                Action(w, "Approve", ApproveUrl);
                Action(w, "Deny", DenyUrl);
            }
            Action(w, "Review in Neti", ReviewUrl);
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return stream.ToArray();
    }

    private static void Action(Utf8JsonWriter w, string title, Uri url) {
        w.WriteStartObject();
        w.WriteString("type", "Action.OpenUrl");
        w.WriteString("title", title);
        w.WriteString("url", url.ToString());
        w.WriteEndObject();
    }

    private static void Runs(Utf8JsonWriter w, IReadOnlyList<(string? Label, string? Value)> lines, bool monospace = false) {
        foreach (var (label, value) in lines) {
            if (label is null && value is null) {
                continue;
            }
            w.WriteStartObject();
            w.WriteString("type", "RichTextBlock");
            w.WriteStartArray("inlines");
            if (label is not null) {
                w.WriteStartObject();
                w.WriteString("type", "TextRun");
                w.WriteString("text", value is null ? label : label + ": ");
                w.WriteString("weight", "Bolder");
                w.WriteEndObject();
            }
            if (value is not null) {
                w.WriteStartObject();
                w.WriteString("type", "TextRun");
                w.WriteString("text", value);
                if (monospace) {
                    w.WriteString("fontType", "Monospace");
                }
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }
    }

    private void WriteArguments(Utf8JsonWriter w) {
        try {
            using var doc = JsonDocument.Parse(ArgumentsJson);
            doc.RootElement.WriteTo(w);
        } catch (JsonException) {
            w.WriteStringValue(ArgumentsJson);
        }
    }

    private string PrettyArguments() {
        try {
            using var doc = JsonDocument.Parse(ArgumentsJson);
            using var stream = new MemoryStream();
            using (var w = new Utf8JsonWriter(stream, Pretty)) {
                doc.RootElement.WriteTo(w);
            }
            return Encoding.UTF8.GetString(stream.ToArray());
        } catch (JsonException) {
            return ArgumentsJson;
        }
    }

    // One line with no live links, so a requester can't forge an "Approve:" line or have mail and chat clients link their text.
    private static string? Inert(string? value) {
        if (value is null) {
            return null;
        }
        var text = new StringBuilder(value.Length);
        foreach (var c in value) {
            text.Append(char.IsControl(c) || char.GetUnicodeCategory(c) is UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
                or UnicodeCategory.Format ? ' ' : c);
        }
        return string.Join(' ', text.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .Replace("://", "[:]//", StringComparison.Ordinal).Replace("www.", "www[.]", StringComparison.OrdinalIgnoreCase);
    }

    private static string Time(DateTimeOffset at) => at.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
}
