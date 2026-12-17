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
