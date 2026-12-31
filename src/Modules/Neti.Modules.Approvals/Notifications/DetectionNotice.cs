using System.Text;
using System.Text.Json;
using Neti.Modules.Approvals.Contracts;
using Neti.Modules.Approvals.Notifications;
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Web;
using static Neti.Modules.Approvals.NoticeText;
using static Neti.Modules.Approvals.TeamsCard;

namespace Neti.Modules.Approvals;

/// <summary>
/// One text a rule blocked Count times between First and Last. DetectionId, Point and ClientName are the latest one's.
/// Public only so Wolverine's generated handlers can take it.
/// </summary>
public sealed record DetectionAlert(
    Guid DetectionId, DateTimeOffset First, DateTimeOffset Last, int Count, IReadOnlyList<string> People, IReadOnlyList<string> Tools, string Server,
    ScanPoint Point, string Rule, Risk Severity, string? ClientName, bool Repeat = false) {
    internal static DetectionAlert From(IEnumerable<BlockedDetection> detections) =>
        detections.OrderBy(d => d.At).Select(d => new DetectionAlert(
            d.Id, d.At, d.At, 1, [d.UserName ?? d.Subject ?? "an unknown person"], [d.Tool], d.Server, d.Point, d.Rule, d.Severity, d.ClientName))
            .Aggregate((earlier, later) => earlier.And(later));

    internal DetectionAlert And(DetectionAlert later) => later with {
        First = First < later.First ? First : later.First,
        Last = Last > later.Last ? Last : later.Last,
        Count = Count + later.Count,
        People = [.. People.Union(later.People)],
        Tools = [.. Tools.Union(later.Tools)],
        Severity = Severity > later.Severity ? Severity : later.Severity,
        Repeat = Repeat || later.Repeat,
    };
}

/// <summary>What a channel is told about blocked detections. Leaves out the matched text, which can hold client data.</summary>
internal sealed record DetectionNotice(DetectionAlert Alert, Uri Url, bool IsTest) : INotice {
    private const string TestText = "This is a test notification from Neti. Nothing was blocked.";
    private const string TextLeftOut = "The matched text is left out because it can hold client data. Open the detection in Neti to read it.";
    private const int ShownNames = 5;

    public static DetectionNotice From(DetectionAlert alert, ApprovalLinks links) => new(alert, links.Detection(alert.DetectionId), IsTest: false);

    public static DetectionNotice Test(ApprovalActor actor, ApprovalLinks links, DateTimeOffset now) => new(
        new DetectionAlert(Guid.Empty, now, now, 1, [actor.Name ?? actor.Subject], ["get_ticket"], "example", ScanPoint.ToolResult, "Example rule",
            Risk.High, "Neti test"),
        new Uri(links.Detection(Guid.Empty), "prompt-security"), IsTest: true);

    private string People => Names(Alert.People);

    private string Tools => Names([.. Alert.Tools.Select(t => $"{Alert.Server}__{t}")]);

    private string Rule => Inert(Alert.Rule) ?? "";

    private string More => Alert.Count == 1 ? "once more" : $"{Alert.Count} more times";

    private string Heading => Alert.Repeat ? $"Blocked again: {Rule}" : $"Blocked: {Rule}";

    public string Title => $"{(IsTest ? "[Test] " : "")}{Heading} on {Inert(Alert.Server)}" + (Alert.Repeat ? $", {More}" : $" for {People}");

    public string Summary => Alert.Repeat
        ? $"The same text was blocked {More} on {Inert(Alert.Server)}, for {People}."
        : Alert.Point switch {
            ScanPoint.ToolArguments => $"Neti refused a call to {Tools} by {People}: what it sent matched a prompt security rule.",
            ScanPoint.ToolDescription => $"Neti left {Tools} out of the tool list shown to {People}: its description matched a prompt security rule.",
            _ => $"Neti held back what {Tools} returned to {People}: it matched a prompt security rule.",
        };

    public IReadOnlyList<(string Label, string Value)> Facts => [
        ("Rule", Rule),
        ("Severity", Alert.Severity.ToString()),
        ("Who", People),
        ("Tool", Tools),
        .. Inert(Alert.ClientName) is { Length: > 0 } client ? [("AI client", client)] : Array.Empty<(string, string)>(),
        ("When", Alert.First == Alert.Last ? Time(Alert.Last) : $"{Time(Alert.First)} to {Time(Alert.Last)}"),
        .. Alert.Count > 1 ? [("Times", $"{Alert.Count}")] : Array.Empty<(string, string)>(),
    ];

    public string PlainText() {
        var text = new StringBuilder();
        if (IsTest) {
            text.AppendLine(TestText).AppendLine();
        }
        text.Append("Open in Neti: ").AppendLine(Url.ToString()).AppendLine();
        text.AppendLine(Summary).AppendLine();
        foreach (var (label, value) in Facts) {
            text.Append(label).Append(": ").AppendLine(value);
        }
        return text.AppendLine().AppendLine(TextLeftOut).ToString();
    }

    public Task<string> HtmlAsync(IServiceProvider services) => ComponentHtml.RenderAsync<DetectionEmail>(services, new Dictionary<string, object?> {
        [nameof(DetectionEmail.TestText)] = IsTest ? TestText : null,
        [nameof(DetectionEmail.Url)] = Url.ToString(),
        [nameof(DetectionEmail.Summary)] = Summary,
        [nameof(DetectionEmail.Facts)] = Facts,
        [nameof(DetectionEmail.Note)] = TextLeftOut,
    });

    public byte[] WebhookJson() {
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream)) {
            w.WriteStartObject();
            w.WriteString("type", IsTest ? "detection.test" : Alert.Repeat ? "detection.repeated" : "detection.blocked");
            w.WriteString("id", Alert.DetectionId);
            w.WriteString("firstAt", Alert.First);
            w.WriteString("lastAt", Alert.Last);
            w.WriteNumber("count", Alert.Count);
            Strings(w, "people", Alert.People);
            w.WriteString("app", Inert(Alert.ClientName));
            w.WriteString("server", Alert.Server);
            Strings(w, "tools", Alert.Tools);
            w.WriteString("checked", Alert.Point.ToString());
            w.WriteString("rule", Rule);
            w.WriteString("severity", Alert.Severity.ToString());
            w.WriteString("url", Url.ToString());
            w.WriteEndObject();
        }
        return stream.ToArray();
    }

    public byte[] TeamsJson() => TeamsCard.Build(IsTest ? "Test notification: blocked detection" : Alert.Repeat ? "Blocked again" : "Blocked by prompt security", w => {
        Runs(w, [(null, IsTest ? TestText : null), (null, Summary)]);
        Runs(w, [.. Facts.Select(f => ((string?)f.Label, (string?)f.Value))]);
        Runs(w, [(null, TextLeftOut)]);
    }, [("Open in Neti", Url)]);

    private static void Strings(Utf8JsonWriter w, string name, IReadOnlyList<string> values) {
        w.WriteStartArray(name);
        foreach (var value in values) {
            w.WriteStringValue(Inert(value));
        }
        w.WriteEndArray();
    }

    private static string Names(IReadOnlyList<string> values) {
        var shown = values.Take(ShownNames).Select(v => Inert(v) ?? "").ToList();
        if (values.Count > ShownNames) {
            shown.Add($"{values.Count - ShownNames} more");
        }
        return shown.Count == 1 ? shown[0] : $"{string.Join(", ", shown.SkipLast(1))} and {shown[^1]}";
    }
}
