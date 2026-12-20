using Microsoft.EntityFrameworkCore;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

internal sealed class AuditDestinations(IDbContextFactory<AuditDbContext> databases) : IAuditDestinations {
    public async ValueTask<IReadOnlyList<AuditDestinationInfo>> ListAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var records = await db.Destinations.AsNoTracking().OrderBy(d => d.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            return records.Select(DestinationRules.ToInfo).ToList();
        }
    }
}
