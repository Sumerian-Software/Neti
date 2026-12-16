using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Security;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Registry;

internal sealed class McpServerSecrets(IDbContextFactory<RegistryDbContext> databases, ISecretProtector protector) : IMcpServerSecrets {
    public async ValueTask<string?> GetClientSecretAsync(Guid serverId, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var secret = await db.McpServers.AsNoTracking().Where(s => s.Id == serverId).Select(s => s.OAuthClientSecret)
                .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            return secret is null ? null : protector.Unprotect(secret, ServerRules.SecretContext(serverId));
        }
    }

    public async ValueTask<string?> GetApiKeyAsync(Guid serverId, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var key = await db.McpServers.AsNoTracking().Where(s => s.Id == serverId).Select(s => s.ApiKey)
                .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            return key is null ? null : protector.Unprotect(key, ServerRules.ApiKeyContext(serverId));
        }
    }
}
