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
    string? TraceId);

/// <summary>Filters for browsing the audit trail. Text filters match anywhere, case-insensitively.</summary>
public sealed record AuditQuery(
    string? Action = null,
    string? Actor = null,
    string? Target = null,
    AuditOutcome? Outcome = null,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null,
    int Skip = 0,
    int Take = 50);

/// <summary>One page of audit events, newest first.</summary>
public sealed record AuditPage(IReadOnlyList<AuditEntry> Entries, int Total);

/// <summary>Reads the audit trail.</summary>
public interface IAuditLog {
    /// <summary>Events matching the query, newest first.</summary>
    ValueTask<AuditPage> QueryAsync(AuditQuery query, CancellationToken cancellationToken);

    /// <summary>Every event matching the query's filters, oldest first, ignoring Skip and Take; for downloads.</summary>
    IAsyncEnumerable<AuditEntry> StreamAsync(AuditQuery query, CancellationToken cancellationToken);

    /// <summary>How much the trail holds and how long it is kept. Row counts are the planner's estimate.</summary>
    ValueTask<AuditStorage> StorageAsync(CancellationToken cancellationToken);
}

/// <summary>Size of the audit trail. RetentionDays of 0 means events are kept forever.</summary>
public sealed record AuditStorage(long EstimatedEvents, long Bytes, DateTimeOffset? Oldest, int RetentionDays);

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

/// <summary>Reads the state of the audit exporters: configured ones, then destinations added in the admin UI.</summary>
public interface IAuditExportStatus {
    /// <summary>Every exporter. DestinationId is set for destinations added in the admin UI.</summary>
    ValueTask<IReadOnlyList<AuditExportState>> ListAsync(CancellationToken cancellationToken);
}
