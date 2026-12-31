using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Neti.Modules.Approvals;

/// <summary>Something a channel can deliver, rendered for each kind of channel.</summary>
internal interface INotice {
    string Title { get; }

    string PlainText();

    Task<string> HtmlAsync(IServiceProvider services);

    byte[] WebhookJson();

    byte[] TeamsJson();
}

internal static class NoticeText {
    // One line with no live links, so a requester can't forge an "Approve:" line or have mail and chat clients link their text.
    public static string? Inert(string? value) {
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

    public static string Time(DateTimeOffset at) => at.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
}

internal static class TeamsCard {
    public static byte[] Build(string title, Action<Utf8JsonWriter> body, IReadOnlyList<(string Title, Uri Url)> actions) {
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
            w.WriteString("text", title);
            w.WriteBoolean("wrap", true);
            w.WriteEndObject();
            body(w);
            w.WriteEndArray();
            w.WriteStartArray("actions");
            foreach (var (label, url) in actions) {
                Action(w, label, url);
            }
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

    // TextRuns don't render markdown, so values from requesters and MCP servers can't add links to the card.
    public static void Runs(Utf8JsonWriter w, IReadOnlyList<(string? Label, string? Value)> lines, bool monospace = false) {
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
}
