using Neti.Abstractions.Audit;

namespace Neti.Modules.Audit.Contracts;

/// <summary>A stored audit event.</summary>
public sealed record AuditEntry(
    long Id,
    DateTimeOffset OccurredAt,
    string Action,
    AuditOutcome Outcome,
    string? Actor,
    string? ActorName,
    string? ClientId,
    string? Target,
    string? Reason,
    double? DurationMs,
    string? TraceId,
    string? ClientIp = null);

/// <summary>Filters for browsing the audit trail. Text filters match anywhere, case-insensitively.</summary>
public sealed record AuditQuery(
    string? Action = null,
    string? Actor = null,
    string? Target = null,
    AuditOutcome? Outcome = null,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null,
    int Skip = 0,
    int Take = 50,
    IReadOnlyList<string>? ExcludeReasons = null);

/// <summary>One page of audit events, newest first.</summary>
public sealed record AuditPage(IReadOnlyList<AuditEntry> Entries, int Total);

/// <summary>Size of the audit trail. RetentionDays of 0 means events are kept forever.</summary>
public sealed record AuditStorage(long Events, DateTimeOffset? Oldest, int RetentionDays);

/// <summary>Where one audit exporter is: what it shipped, what is waiting, and its last error.</summary>
public sealed record AuditExportState(
    string Name,
    string Type,
    string Destination,
    bool Enabled,
    long? LastEventId,
    long Exported,
    long Pending,
    DateTimeOffset? LastSuccessAt,
    string? LastError,
    DateTimeOffset? LastErrorAt,
    int ConsecutiveFailures,
    string? Node,
    Guid? DestinationId = null);

/// <summary>A page of the audit trail. Replies <see cref="AuditPage"/>.</summary>
public sealed record QueryAudit(AuditQuery Query);

/// <summary>How much the audit trail holds. Replies <see cref="AuditStorage"/>.</summary>
public sealed record GetAuditStorage;

/// <summary>Each destination's delivery state. Replies <see cref="AuditExports"/>.</summary>
public sealed record ListAuditExports;

/// <summary>Each destination's delivery state.</summary>
public sealed record AuditExports(IReadOnlyList<AuditExportState> Items);

/// <summary>The configured destinations. Replies <see cref="AuditDestinationList"/>.</summary>
public sealed record ListAuditDestinations;

/// <summary>The configured destinations.</summary>
public sealed record AuditDestinationList(IReadOnlyList<AuditDestinationInfo> Items);

/// <summary>
/// Each server's health read from the audit trail over the last hour, so every node agrees and a restart forgets nothing.
/// Replies <see cref="ServerHealthReport"/>.
/// </summary>
public sealed record GetServerHealth(IReadOnlyList<string> Servers);

/// <summary>Health of the servers asked about.</summary>
public sealed record ServerHealthReport(IReadOnlyList<ServerCallHealth> Items);

/// <summary>
/// A server's recent calls. Failing when its latest call failed because the server, not the tool, didn't answer;
/// <c>LastFailure</c> is then <c>server_unavailable</c>, <c>server_timeout</c> or <c>server_disconnected</c>.
/// </summary>
public sealed record ServerCallHealth(string Server, bool Failing, int Calls, int ServerFailures, DateTimeOffset? LastCallAt, string? LastFailure);
