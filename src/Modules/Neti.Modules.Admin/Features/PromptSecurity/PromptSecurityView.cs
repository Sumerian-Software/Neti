using System.Globalization;
using MudBlazor;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.Admin.Features.PromptSecurity;

internal sealed record ShowRule(string RuleId);

internal sealed record CreateException;

internal sealed record Navigate(int Delta);

internal sealed record AllowanceRequest(int Days, string Reason);

/// <summary>How prompt security values are shown in the admin UI.</summary>
internal static class PromptSecurityView {
    public static string Label(ScanPoint point) => point switch {
        ScanPoint.ToolArguments => "Tool arguments",
        ScanPoint.ToolResult => "Tool result",
        _ => "Tool description",
    };

    public static string Label(DetectionStatus status) => status == DetectionStatus.FalsePositive ? "False positive" : status.ToString();

    public static string Outcome(ScanAction action) => action switch {
        ScanAction.Block => "Blocked",
        ScanAction.Redact => "Redacted",
        _ => "Logged",
    };

    public static Color Color(Risk severity) => severity switch {
        Risk.Critical => MudBlazor.Color.Error,
        Risk.High => MudBlazor.Color.Secondary,
        Risk.Medium => MudBlazor.Color.Warning,
        _ => MudBlazor.Color.Default,
    };

    public static string Icon(Risk severity) => severity switch {
        Risk.Critical => Icons.Material.Filled.Report,
        Risk.High => Icons.Material.Filled.Warning,
        Risk.Medium => Icons.Material.Outlined.ErrorOutline,
        _ => Icons.Material.Outlined.Info,
    };

    public static Color Color(ScanAction action) => action switch {
        ScanAction.Block => MudBlazor.Color.Error,
        ScanAction.Redact => MudBlazor.Color.Warning,
        _ => MudBlazor.Color.Info,
    };

    public static string Ago(DateTimeOffset at) {
        var span = DateTimeOffset.Now - at;
        return span.TotalMinutes < 1 ? "just now"
            : span.TotalMinutes < 60 ? $"{(int)span.TotalMinutes} min ago"
            : span.TotalHours < 24 ? $"{(int)span.TotalHours} h ago"
            : $"{(int)span.TotalDays} d ago";
    }

    public static string Exact(DateTimeOffset at) => at.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'zzz", CultureInfo.InvariantCulture);

    /// <summary>Who received the scanned content: the server for arguments, the model otherwise.</summary>
    public static string ReceiverLabel(DetectionInfo detection) => detection.Point == ScanPoint.ToolArguments ? "Server received" : "Model saw";

    public static string Received(DetectionInfo detection) {
        var what = detection.Point switch {
            ScanPoint.ToolArguments => "arguments",
            ScanPoint.ToolDescription => "description",
            _ => "result",
        };
        return (detection.Point, detection.Outcome) switch {
            (ScanPoint.ToolArguments, ScanAction.Block) => $"Nothing: the call was refused before it reached {detection.Server}.",
            (ScanPoint.ToolDescription, ScanAction.Block) => $"Nothing: {detection.Server}__{detection.Tool} was left out of the tool list.",
            (_, ScanAction.Block) => "Nothing: the result was withheld and the client was told prompt security blocked it.",
            (_, ScanAction.Redact) => $"The {what} with the match replaced by [redacted by Neti: {detection.Rule.ToLowerInvariant()}].",
            _ => $"The {what} unchanged.",
        };
    }

    /// <summary>Whether this was recorded outside Enforce by a rule that would have acted on it.</summary>
    public static bool Would(DetectionInfo detection) => detection.Mode != ScanMode.Enforce && detection.RuleAction != ScanAction.Log;

    public static string OutcomeLabel(DetectionInfo detection) =>
        Would(detection) ? $"Would {detection.RuleAction.ToString().ToLowerInvariant()}" : Outcome(detection.Outcome);

    public static string OutcomeHint(DetectionInfo detection) =>
        Would(detection) ? $"Recorded under {detection.Mode}; Enforce would {detection.RuleAction.ToString().ToLowerInvariant()} this." : "";

    public static Color OutcomeColor(DetectionInfo detection) => Color(Would(detection) ? detection.RuleAction : detection.Outcome);

    public static string Client(DetectionInfo detection) => detection.ClientName ?? detection.ClientId ?? "";

    public static string Expires(DateTimeOffset at) {
        var left = at - DateTimeOffset.Now;
        return left.TotalHours < 24 ? $"in {Math.Max(1, (int)Math.Ceiling(left.TotalHours))} h" : $"in {(int)Math.Ceiling(left.TotalDays)} d";
    }

    /// <summary>A history entry as "local time · text"; entries written before times were recorded show as stored.</summary>
    public static string History(string entry) {
        var tab = entry.IndexOf('\t', StringComparison.Ordinal);
        return tab > 0 && DateTimeOffset.TryParse(entry[..tab], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at)
            ? $"{at.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} · {entry[(tab + 1)..]}"
            : entry;
    }

    /// <summary>A one-line preview of a match, invisible characters shown as code points.</summary>
    public static string Preview(string match, int max = 56) {
        var text = new System.Text.StringBuilder(match.Length);
        for (var i = 0; i < match.Length; i++) {
            var c = match[i];
            if (c == '\udb40' && i + 1 < match.Length && char.IsLowSurrogate(match[i + 1])) {
                text.Append($"[U+{char.ConvertToUtf32(c, match[++i]):X}]");
            } else if (c is '\u200b' or '\u200c' or '\u200d' or '\u2060' or '\ufeff' or '\u001b' || c is >= '\u202a' and <= '\u202e' || c is >= '\u2066' and <= '\u2069') {
                text.Append($"[U+{(int)c:X4}]");
            } else {
                text.Append(char.IsWhiteSpace(c) ? ' ' : c);
            }
        }
        return text.Length <= max ? text.ToString() : text.ToString(0, max) + "…";
    }

    public static string Range(int days) => days == 1 ? "24 h" : $"{days} d";
}
