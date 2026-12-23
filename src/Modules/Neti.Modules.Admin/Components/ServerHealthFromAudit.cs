using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Admin.Components;

/// <summary>
/// A server's health read from the audit trail, so every node agrees and a restart forgets nothing: failing when its
/// latest call in the window failed because the server, not the tool, didn't answer.
/// </summary>
internal sealed record AuditHealth(bool Failing, int Calls, int ServerFailures, DateTimeOffset? LastCallAt, string? LastFailure);

internal static class ServerHealthFromAudit {
    public static readonly TimeSpan Window = TimeSpan.FromHours(1);

    public static async Task<Dictionary<string, AuditHealth>> ReadAsync(AuditLogClient audit, IEnumerable<McpServerInfo> servers, CancellationToken ct) {
        var report = await audit.ServerHealthAsync([.. servers.Where(s => s.Enabled).Select(s => s.Name)], ct).ConfigureAwait(false);
        return report.ToDictionary(h => h.Server, h => new AuditHealth(h.Failing, h.Calls, h.ServerFailures, h.LastCallAt, h.LastFailure),
            StringComparer.Ordinal);
    }

    public static string Describe(string? reason) => reason switch {
        "server_timeout" => "didn't answer in time",
        "server_disconnected" => "lost the connection before answering",
        _ => "unreachable",
    };
}
