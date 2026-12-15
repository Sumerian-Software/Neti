using Microsoft.EntityFrameworkCore;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Registry;

internal sealed class McpServerDirectory(IDbContextFactory<RegistryDbContext> databases) : IMcpServerDirectory {
    public async ValueTask<IReadOnlyList<McpServerInfo>> ListAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var records = await db.McpServers.AsNoTracking().OrderBy(s => s.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            return records.Select(ToInfo).ToList();
        }
    }

    internal static McpServerInfo ToInfo(McpServerRecord r) =>
        new(r.Id, r.Name, r.DisplayName, new Uri(r.Url), r.Enabled, r.CreatedAt, r.UpdatedAt, r.UpdatedBy, r.Version);
}
