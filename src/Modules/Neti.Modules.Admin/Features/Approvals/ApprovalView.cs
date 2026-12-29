using Neti.Modules.Admin.Components;
using System.Text.Encodings.Web;
using System.Text.Json;
using MudBlazor;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Admin.Features.Approvals;

/// <summary>How approval values are shown in the admin UI.</summary>
internal static class ApprovalView {
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public static string Ago(DateTimeOffset at) {
        var span = DateTimeOffset.Now - at;
        return span.TotalMinutes < 1 ? "just now"
            : span.TotalMinutes < 60 ? $"{(int)span.TotalMinutes} min ago"
            : span.TotalHours < 24 ? $"{(int)span.TotalHours} h ago"
            : $"{(int)span.TotalDays} d ago";
    }

    public static string Until(DateTimeOffset at) {
        var span = at - DateTimeOffset.Now;
        return span <= TimeSpan.Zero ? "expired"
            : span.TotalMinutes < 60 ? $"in {Math.Max(1, (int)span.TotalMinutes)} min"
            : span.TotalHours < 48 ? $"in {(int)span.TotalHours} h"
            : $"in {(int)span.TotalDays} d";
    }

    public static string Exact(DateTimeOffset at) => NetiTime.Minutes(at);

    public static string? Provider(string? subject) => subject?.IndexOf(':', StringComparison.Ordinal) is > 0 and var at ? subject[..at] : null;

    /// <summary>True when the requester's name or email resembles the approver's, ignoring admin-style suffixes.</summary>
    public static bool LooksLike(ApprovalInfo approval, string approverSubject, string? approverName) {
        if (approval.Subject is null || approval.Subject == approverSubject) {
            return false;
        }
        var mine = Stem(approverName);
        return mine.Length >= 3 && (mine == Stem(approval.PersonName) || mine == Stem(approval.Subject[(approval.Subject.IndexOf(':', StringComparison.Ordinal) + 1)..]));
    }

    private static string Stem(string? name) {
        if (string.IsNullOrWhiteSpace(name)) {
            return "";
        }
        var local = name.Split('@')[0].ToLowerInvariant();
        foreach (var affix in new[] { "admin", "adm", "priv", "sa" }) {
            if (local.EndsWith(affix, StringComparison.Ordinal) && local.Length > affix.Length + 2) {
                local = local[..^affix.Length];
            }
            if (local.StartsWith(affix, StringComparison.Ordinal) && local.Length > affix.Length + 2) {
                local = local[affix.Length..];
            }
        }
        return new string([.. local.Where(char.IsLetterOrDigit)]);
    }

    public static string Person(ApprovalInfo approval) => approval.PersonName ?? approval.Subject ?? "Unknown person";

    public static string Whom(StandingApprovalInfo s) =>
        s.GroupId is not null ? $"the {s.PersonName} group" : s.Subject is null ? "everyone" : s.PersonName ?? s.Subject;

    public static string Tool(ApprovalInfo approval) => approval.QualifiedTool;

    public static Color Color(RiskLevel risk) => risk switch {
        RiskLevel.High => MudBlazor.Color.Error,
        RiskLevel.Medium => MudBlazor.Color.Warning,
        _ => MudBlazor.Color.Default,
    };

    public static string Icon(RiskLevel risk) => risk switch {
        RiskLevel.High => Icons.Material.Filled.Warning,
        RiskLevel.Medium => Icons.Material.Outlined.ErrorOutline,
        _ => Icons.Material.Outlined.Info,
    };

    public static string Label(RiskLevel risk) => risk.Label();

    public static string Label(ApprovalTier tier) => tier switch {
        ApprovalTier.Requester => "Requester confirms",
        ApprovalTier.SecondPerson => "Second person",
        _ => "Nobody",
    };

    public static string Label(ApprovalState state) => state switch {
        ApprovalState.Pending => "Pending",
        ApprovalState.Approved => "Approved, not run yet",
        ApprovalState.Used => "Ran",
        ApprovalState.Denied => "Denied",
        ApprovalState.Expired => "Expired",
        ApprovalState.Revoked => "Revoked",
        ApprovalState.Withdrawn => "Withdrawn",
        _ => "Monitored",
    };

    public static string Label(ApprovalInfo approval) => approval switch {
        { State: ApprovalState.Expired, DecidedAt: not null } => "Approved, expired unused",
        { State: ApprovalState.Used } when Covered(approval) => "Ran · standing approval",
        _ => Label(approval.State),
    };

    public static Color Color(ApprovalState state) => state switch {
        ApprovalState.Approved or ApprovalState.Used => MudBlazor.Color.Success,
        ApprovalState.Denied => MudBlazor.Color.Error,
        ApprovalState.Pending => MudBlazor.Color.Info,
        _ => MudBlazor.Color.Default,
    };

    public static string Label(ToolApprovalRule rule) => rule switch {
        ToolApprovalRule.AlwaysConfirm => "Always ask the requester",
        ToolApprovalRule.AlwaysApprove => "Always need a second person",
        ToolApprovalRule.Never => "Never ask",
        _ => "Follow the assessment",
    };

    public static string Label(ConditionalRuleInfo rule) =>
        Label(rule.Rule) + (rule.Rule != ToolApprovalRule.Never ? "" : rule.CoversHigh ? ", even high risk" : ", except high risk");

    public static string Label(NotificationKind kind) => kind switch {
        NotificationKind.Smtp => "Email (SMTP)",
        NotificationKind.Graph => "Email (Microsoft 365)",
        NotificationKind.Webhook => "Webhook",
        _ => "Microsoft Teams",
    };

    /// <summary>Whether a standing approval ran the call; older records only say so in their reasons.</summary>
    public static bool Covered(ApprovalInfo approval) =>
        approval.StandingId is not null || approval.Reasons.Any(r => r.StartsWith(CoveredPrefix, StringComparison.Ordinal));

    private const string CoveredPrefix = "covered by a standing approval";

    public static string Reasons(ApprovalInfo approval) {
        var text = string.Join("; ", approval.Reasons.Where(r => !string.IsNullOrWhiteSpace(r) && !r.StartsWith(CoveredPrefix, StringComparison.Ordinal)));
        return text.Length == 0 ? "" : char.ToUpperInvariant(text[0]) + text[1..];
    }

    /// <summary>What the call does, in one line: the item count, or the start of its longest argument (usually the script).</summary>
    public static string Gist(ApprovalInfo approval) {
        try {
            using var document = System.Text.Json.JsonDocument.Parse(approval.ArgumentsJson);
            if (document.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object) {
                return Shorten(document.RootElement.GetRawText());
            }
            var fields = document.RootElement.EnumerateObject().Where(p => p.Value.ValueKind != System.Text.Json.JsonValueKind.String
                || !string.Equals(p.Value.GetString() ?? "", approval.Client, StringComparison.Ordinal)).ToList();
            var list = fields.FirstOrDefault(p => p.Value.ValueKind == System.Text.Json.JsonValueKind.Array);
            if (list.Value.ValueKind == System.Text.Json.JsonValueKind.Array) {
                return $"{list.Value.GetArrayLength()} items in {list.Name}";
            }
            var longest = fields.Where(p => p.Value.ValueKind == System.Text.Json.JsonValueKind.String).OrderByDescending(p => p.Value.GetString()!.Length).FirstOrDefault();
            if (longest.Value.ValueKind != System.Text.Json.JsonValueKind.String) {
                return Shorten(document.RootElement.GetRawText());
            }
            var text = longest.Value.GetString()!;
            var commas = text.Count(c => c == ',');
            return commas >= 9 ? $"{commas + 1} items in {longest.Name}" : Shorten(text);
        } catch (System.Text.Json.JsonException) {
            return Shorten(approval.ArgumentsJson);
        }
    }

    private static string Shorten(string text) {
        var line = text.Split('\n')[0].Trim();
        return line.Length <= 100 ? line : line[..100] + "…";
    }

    /// <summary>The argument that names many items, split into those items, so an approver can read each one.</summary>
    public static (string Name, IReadOnlyList<string> Items)? Bulk(string json) {
        try {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object) {
                return null;
            }
            foreach (var property in document.RootElement.EnumerateObject()) {
                if (property.Value.ValueKind == JsonValueKind.Array && property.Value.GetArrayLength() >= 10) {
                    return (property.Name, [.. property.Value.EnumerateArray().Select(v => v.ValueKind == JsonValueKind.String ? v.GetString()! : v.GetRawText())]);
                }
                if (property.Value.ValueKind == JsonValueKind.String && property.Value.GetString() is { } text && !text.Contains('\n', StringComparison.Ordinal)) {
                    var items = text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    if (items.Length >= 10) {
                        return (property.Name, items);
                    }
                }
            }
        } catch (JsonException) {
        }
        return null;
    }

    public static string Pretty(string json) {
        if (string.IsNullOrWhiteSpace(json)) {
            return "{}";
        }
        try {
            using var document = JsonDocument.Parse(json);
            return JsonSerializer.Serialize(document.RootElement, Indented);
        } catch (JsonException) {
            return json;
        }
    }
}

/// <summary>What an approver chose in the decision dialog; the page sends it, after an undo window for denials.</summary>
public sealed record ApprovalDecision(ApprovalChoice Choice, string? Comment, ApprovalScope Scope = ApprovalScope.Once, int? StandingDays = null,
    Guid? GroupId = null, string? GroupName = null);

public enum ApprovalChoice {
    Approve,
    Deny,
    Revoke,
    Withdraw,
}

internal static class ChannelErrors {
    /// <summary>A delivery error in words people can act on; the raw text stays available as a tooltip.</summary>
    public static string Plain(string error) {
        var host = System.Text.RegularExpressions.Regex.Match(error, @"\(([^():\s]+)(:\d+)?\)").Groups[1].Value;
        var target = host.Length > 0 ? host : "the server";
        return error switch {
            _ when error.Contains("nodename nor servname", StringComparison.OrdinalIgnoreCase)
                || error.Contains("No such host", StringComparison.OrdinalIgnoreCase)
                || error.Contains("Name or service not known", StringComparison.OrdinalIgnoreCase) => $"Couldn't find {target}. Check the address or DNS.",
            _ when error.Contains("refused", StringComparison.OrdinalIgnoreCase) => $"{target} refused the connection.",
            _ when error.Contains("timed out", StringComparison.OrdinalIgnoreCase) || error.Contains("timeout", StringComparison.OrdinalIgnoreCase) =>
                $"{target} didn't answer in time.",
            _ when error.Contains("certificate", StringComparison.OrdinalIgnoreCase) || error.Contains("SSL", StringComparison.Ordinal) =>
                $"{target}'s certificate wasn't accepted.",
            _ => error,
        };
    }
}
