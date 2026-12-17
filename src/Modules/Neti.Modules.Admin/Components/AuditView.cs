using System.Globalization;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Admin.Components;

internal static class AuditView {
    public static string When(DateTimeOffset at) => at.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    /// <summary>A reason of only key=value pairs reads as its values; anything else is shown as written.</summary>
    public static string? Reason(string? reason) {
        if (string.IsNullOrWhiteSpace(reason)) {
            return null;
        }
        var parts = reason.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 1 && parts.All(p => p.IndexOf('=') is > 0 and var i && i < p.Length - 1)
            ? string.Join(" · ", parts.Select(p => p[(p.IndexOf('=') + 1)..]))
            : reason;
    }

    public static string? ShortClient(string? client) => client is { Length: > 18 } c ? c[..16] + "…" : client;

    public static string? Duration(AuditEntry e) => e.DurationMs?.ToString("0.#", CultureInfo.InvariantCulture) is { } ms ? $"{ms} ms" : null;
}
