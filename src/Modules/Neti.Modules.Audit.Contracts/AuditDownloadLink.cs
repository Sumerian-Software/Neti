using System.Globalization;

namespace Neti.Modules.Audit.Contracts;

/// <summary>The Audit module's download address, which streams the filtered audit trail as CSV or JSON Lines.</summary>
public static class AuditDownloadLink {
    /// <summary>Where downloads are served.</summary>
    public const string Path = "/admin/audit/download";

    /// <summary>The download link for the given format (<c>csv</c> or <c>jsonl</c>) and filters.</summary>
    public static Uri Url(string format, AuditQuery query) {
        ArgumentNullException.ThrowIfNull(query);
        var parts = new List<string> { $"format={format}" };
        void Add(string name, string? value) {
            if (!string.IsNullOrWhiteSpace(value)) {
                parts.Add($"{name}={Uri.EscapeDataString(value.Trim())}");
            }
        }
        Add("action", query.Action);
        Add("actor", query.Actor);
        Add("target", query.Target);
        Add("outcome", query.Outcome?.ToString());
        Add("from", query.From?.ToString("O", CultureInfo.InvariantCulture));
        Add("to", query.To?.ToString("O", CultureInfo.InvariantCulture));
        Add("exclude", query.ExcludeReasons is { Count: > 0 } excluded ? string.Join(',', excluded) : null);
        return new Uri($"{Path}?{string.Join('&', parts)}", UriKind.Relative);
    }
}
