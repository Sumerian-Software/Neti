using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Security;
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
        new(r.Id, r.Name, r.DisplayName, new Uri(r.Url), r.Enabled,
            new McpServerAuth(AuthModes.Parse(r.AuthMode), r.OAuthIssuer, r.OAuthClientId, r.OAuthClientSecret is not null, r.OAuthScopes,
                r.ApiKeyHeader, r.ApiKey is not null),
            r.CreatedAt, r.UpdatedAt, r.UpdatedBy, r.Version);
}

internal sealed class McpServerSecrets(IDbContextFactory<RegistryDbContext> databases, ISecretProtector protector) : IMcpServerSecrets {
    public async ValueTask<string?> GetClientSecretAsync(Guid serverId, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var secret = await db.McpServers.AsNoTracking().Where(s => s.Id == serverId).Select(s => s.OAuthClientSecret)
                .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            return secret is null ? null : protector.Unprotect(secret, McpServerHandler.SecretContext(serverId));
        }
    }

    public async ValueTask<string?> GetApiKeyAsync(Guid serverId, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var key = await db.McpServers.AsNoTracking().Where(s => s.Id == serverId).Select(s => s.ApiKey)
                .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            return key is null ? null : protector.Unprotect(key, McpServerHandler.ApiKeyContext(serverId));
        }
    }
}
