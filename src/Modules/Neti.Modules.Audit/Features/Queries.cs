using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

/// <summary>Answers other modules' questions about the audit trail and its destinations.</summary>
public static class AuditQueryHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AuditPage> Handle(QueryAudit query, IAuditLog log, CancellationToken cancellationToken) =>
        await log.QueryAsync(query.Query, cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static async Task<AuditStorage> Handle(GetAuditStorage query, IAuditLog log, CancellationToken cancellationToken) =>
        await log.StorageAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static async Task<AuditExports> Handle(ListAuditExports query, IAuditExportStatus status, CancellationToken cancellationToken) =>
        new(await status.ListAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<AuditDestinationList> Handle(ListAuditDestinations query, IAuditDestinations destinations, CancellationToken cancellationToken) =>
        new(await destinations.ListAsync(cancellationToken).ConfigureAwait(false));
}

/// <summary>Reads servers' health from the tool calls the audit trail recorded in the last hour.</summary>
public static class ServerHealthQueryHandler {
    // Tool names are <server>__<tool>: McpServerNames.ToolSeparator in Registry.Contracts.
    private const string ToolSeparator = "__";
    private static readonly TimeSpan Window = TimeSpan.FromHours(1);
    private static readonly string[] ServerFailures = ["server_unavailable", "server_timeout", "server_disconnected"];

    /// <summary>Wolverine handler.</summary>
    public static async Task<ServerHealthReport> Handle(GetServerHealth query, IAuditLog log, TimeProvider time, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        var since = time.GetUtcNow() - Window;
        var items = new List<ServerCallHealth>();
        foreach (var server in query.Servers.Distinct(StringComparer.Ordinal).Take(200)) {
            var prefix = server + ToolSeparator;
            var page = await log.QueryAsync(new AuditQuery(Action: "mcp.tool.call", Target: prefix, From: since, Take: 100), cancellationToken).ConfigureAwait(false);
            var calls = page.Entries.Where(e => e.Target?.StartsWith(prefix, StringComparison.Ordinal) == true && e.Outcome != AuditOutcome.Denied).ToList();
            var failures = calls.Where(e => e.Outcome == AuditOutcome.Failure && ServerFailures.Contains(e.Reason?.Split(' ', 2)[0])).ToList();
            var latest = calls.FirstOrDefault();
            items.Add(new ServerCallHealth(server, latest is not null && failures.Count > 0 && ReferenceEquals(latest, failures[0]),
                calls.Count, failures.Count, latest?.OccurredAt, failures.FirstOrDefault()?.Reason));
        }
        return new ServerHealthReport(items);
    }
}
