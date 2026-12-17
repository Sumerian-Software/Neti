using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Admin;

/// <summary>Streams the filtered audit trail as CSV or JSON Lines, oldest first, and records who downloaded what.</summary>
internal static class AuditDownload {
    public const string Path = "/admin/audit/download";

    private static readonly string[] Header =
        ["id", "time", "action", "outcome", "actor", "actor_name", "client_id", "target", "reason", "duration_ms", "trace_id"];

    public static void Map(IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet(Path, DownloadAsync).RequireAuthorization(NetiPermissions.Policy(NetiPermissions.AuditDownload)).ExcludeFromDescription();

    /// <summary>The download link for the given filters.</summary>
    public static string Url(string format, AuditQuery query) {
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
        return $"{Path}?{string.Join('&', parts)}";
    }

    private static async Task DownloadAsync(HttpContext http, IAuditLog log, IAuditWriter audit, TimeProvider time) {
        var q = http.Request.Query;
        var format = q["format"].ToString();
        if (format is not ("csv" or "jsonl")) {
            http.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
        var query = new AuditQuery(
            q["action"], q["actor"], q["target"],
            Enum.TryParse<AuditOutcome>(q["outcome"], out var outcome) ? outcome : null,
            Date(q["from"]), Date(q["to"]));
        var ct = http.RequestAborted;
        var subject = http.User.FindFirst(NetiClaims.Subject)?.Value;
        var stamp = time.GetUtcNow().ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);

        await audit.WriteAsync(new AuditEvent {
            Action = "audit.downloaded",
            Outcome = AuditOutcome.Success,
            Actor = subject,
            ActorName = http.User.FindFirst(NetiClaims.Name)?.Value,
            Reason = Describe(format, query),
        }, ct).ConfigureAwait(false);

        http.Response.ContentType = format == "csv" ? "text/csv; charset=utf-8" : "application/x-ndjson; charset=utf-8";
        http.Response.Headers.ContentDisposition = $"attachment; filename=\"neti-audit-{stamp}.{format}\"";
        http.Response.Headers.CacheControl = "no-store";
        var writer = new StreamWriter(http.Response.Body, new UTF8Encoding(false), 64 * 1024);
        await using (writer.ConfigureAwait(false)) {
            if (format == "csv") {
                await writer.WriteLineAsync(string.Join(',', Header)).ConfigureAwait(false);
            }
            await foreach (var e in log.StreamAsync(query, ct).ConfigureAwait(false)) {
                await writer.WriteLineAsync(format == "csv" ? Csv(e) : Json(e)).ConfigureAwait(false);
            }
        }
    }

    private static DateTimeOffset? Date(string? value) =>
        DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date) ? date : null;

    private static string Describe(string format, AuditQuery q) {
        var filters = new[] {
            q.Action is { Length: > 0 } ? $"action~{q.Action}" : null,
            q.Actor is { Length: > 0 } ? $"who~{q.Actor}" : null,
            q.Target is { Length: > 0 } ? $"target~{q.Target}" : null,
            q.Outcome is { } o ? $"outcome={o}" : null,
            q.From is { } f ? $"from={f:O}" : null,
            q.To is { } t ? $"to={t:O}" : null,
        }.OfType<string>().ToList();
        return $"{format}: {(filters.Count == 0 ? "everything" : string.Join(' ', filters))}";
    }

    private static string Csv(AuditEntry e) => string.Join(',',
        e.Id.ToString(CultureInfo.InvariantCulture),
        e.OccurredAt.UtcDateTime.ToString("O", CultureInfo.InvariantCulture),
        Cell(e.Action), Cell(e.Outcome.ToString()), Cell(e.Actor), Cell(e.ActorName), Cell(e.ClientId), Cell(e.Target), Cell(e.Reason),
        e.DurationMs?.ToString("0.###", CultureInfo.InvariantCulture) ?? "",
        Cell(e.TraceId));

    // Spreadsheets run cells starting with these as formulas.
    private static string Cell(string? value) {
        if (string.IsNullOrEmpty(value)) {
            return "";
        }
        if (value[0] is '=' or '+' or '-' or '@' or '\t' or '\r') {
            value = "'" + value;
        }
        return value.AsSpan().IndexOfAny(",\"\r\n") >= 0 ? $"\"{value.Replace("\"", "\"\"", StringComparison.Ordinal)}\"" : value;
    }

    private static string Json(AuditEntry e) {
        using var stream = new MemoryStream();
        using (var w = new Utf8JsonWriter(stream)) {
            w.WriteStartObject();
            w.WriteString("log_type", "neti.audit");
            w.WriteNumber("id", e.Id);
            w.WriteString("time", e.OccurredAt.UtcDateTime);
            w.WriteString("action", e.Action);
            w.WriteString("outcome", e.Outcome.ToString());
            Optional(w, "actor", e.Actor);
            Optional(w, "actor_name", e.ActorName);
            Optional(w, "client_id", e.ClientId);
            Optional(w, "target", e.Target);
            Optional(w, "reason", e.Reason);
            if (e.DurationMs is { } ms) {
                w.WriteNumber("duration_ms", ms);
            }
            Optional(w, "trace_id", e.TraceId);
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static void Optional(Utf8JsonWriter w, string name, string? value) {
        if (value is not null) {
            w.WriteString(name, value);
        }
    }
}
