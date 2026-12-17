using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Admin.Components;

/// <summary>
/// A server's health read from the audit trail, so every node agrees and a restart forgets nothing: failing when its
/// latest call in the window failed because the server, not the tool, didn't answer.
/// </summary>
internal sealed record AuditHealth(bool Failing, int Calls, int ServerFailures, DateTimeOffset? LastCallAt, string? LastFailure);

internal static class ServerHealthFromAudit {
    public static readonly TimeSpan Window = TimeSpan.FromHours(1);
    private static readonly string[] ServerFailures = ["server_unavailable", "server_timeout"];

    public static async Task<Dictionary<string, AuditHealth>> ReadAsync(AuditLogClient audit, IEnumerable<McpServerInfo> servers, CancellationToken ct) {
        var since = DateTimeOffset.UtcNow - Window;
        var result = new Dictionary<string, AuditHealth>(StringComparer.Ordinal);
        foreach (var server in servers.Where(s => s.Enabled)) {
            var prefix = server.Name + McpServerNames.ToolSeparator;
            var page = await audit.QueryAsync(new AuditQuery(Action: "mcp.tool.call", Target: prefix, From: since, Take: 100), ct).ConfigureAwait(false);
            var calls = page.Entries.Where(e => e.Target?.StartsWith(prefix, StringComparison.Ordinal) == true && e.Outcome != AuditOutcome.Denied).ToList();
            var failures = calls.Where(e => e.Outcome == AuditOutcome.Failure && ServerFailures.Contains(e.Reason)).ToList();
            var latest = calls.FirstOrDefault();
            result[server.Name] = new AuditHealth(
                latest is not null && failures.Count > 0 && ReferenceEquals(latest, failures[0]),
                calls.Count, failures.Count, latest?.OccurredAt, failures.FirstOrDefault()?.Reason);
        }
        return result;
    }

    public static string Describe(string? reason) => reason == "server_timeout" ? "didn't answer in time" : "unreachable";
}
