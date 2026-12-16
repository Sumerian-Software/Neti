using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Security;

namespace Neti.Modules.Audit;

/// <summary>Opens the audit database for destination changes. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class AuditDestinationStore {
    private readonly IDbContextFactory<AuditDbContext> _databases;

    internal AuditDestinationStore(IDbContextFactory<AuditDbContext> databases, ISecretProtector protector, TimeProvider time) {
        _databases = databases;
        Protector = protector;
        Time = time;
    }

    internal ISecretProtector Protector { get; }

    internal TimeProvider Time { get; }

    internal Task<AuditDbContext> OpenAsync(CancellationToken cancellationToken) => _databases.CreateDbContextAsync(cancellationToken);
}
