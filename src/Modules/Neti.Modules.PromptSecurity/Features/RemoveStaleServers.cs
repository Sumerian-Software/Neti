using Microsoft.EntityFrameworkCore;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Drops server modes and allowances of deleted servers. Runs on every node; the deletes are idempotent.</summary>
public static class PromptSecurityCleanupHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(
        McpServersChanged message, IMcpServerDirectory directory, PromptSecurityStore store, PolicyCache policies,
        CancellationToken cancellationToken) {
        var ids = (await directory.ListAsync(cancellationToken).ConfigureAwait(false)).Select(s => s.Id).ToList();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            await db.ServerModes.Where(s => !ids.Contains(s.ServerId)).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await db.Allowances.Where(a => !ids.Contains(a.ServerId)).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        }
        policies.Invalidate();
    }
}
