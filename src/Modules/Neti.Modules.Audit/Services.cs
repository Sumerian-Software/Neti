using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

/// <summary>Reads the audit trail.</summary>
public interface IAuditLog {
    /// <summary>Events matching the query, newest first.</summary>
    ValueTask<AuditPage> QueryAsync(AuditQuery query, CancellationToken cancellationToken);

    /// <summary>Every event matching the query's filters, oldest first, ignoring Skip and Take; for downloads.</summary>
    IAsyncEnumerable<AuditEntry> StreamAsync(AuditQuery query, CancellationToken cancellationToken);

    /// <summary>How much the trail holds and how long it is kept.</summary>
    ValueTask<AuditStorage> StorageAsync(CancellationToken cancellationToken);
}

/// <summary>Reads the state of the audit exporters: configured ones, then destinations added in the admin UI.</summary>
public interface IAuditExportStatus {
    /// <summary>Every exporter. DestinationId is set for destinations added in the admin UI.</summary>
    ValueTask<IReadOnlyList<AuditExportState>> ListAsync(CancellationToken cancellationToken);
}

/// <summary>Reads destinations added in the admin UI.</summary>
public interface IAuditDestinations {
    /// <summary>Every destination, by name.</summary>
    ValueTask<IReadOnlyList<AuditDestinationInfo>> ListAsync(CancellationToken cancellationToken);
}
